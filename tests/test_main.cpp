#include "connection_tracker.h"
#include "dpi_engine.h"
#include "load_balancer.h"
#include "packet_parser.h"
#include "rule_manager.h"
#include "sni_extractor.h"
#include "types.h"

#include <algorithm>
#include <filesystem>
#include <functional>
#include <iostream>
#include <vector>

using namespace DPI;
using namespace PacketAnalyzer;

namespace {
int failures = 0;

void check(bool condition, const char* name) {
    if (condition) std::cout << "[PASS] " << name << '\n';
    else { std::cerr << "[FAIL] " << name << '\n'; ++failures; }
}

RawPacket packet(std::vector<uint8_t> bytes) {
    RawPacket raw{};
    raw.header.incl_len = static_cast<uint32_t>(bytes.size());
    raw.header.orig_len = raw.header.incl_len;
    raw.data = std::move(bytes);
    return raw;
}

std::vector<uint8_t> ipv4Packet(uint8_t protocol, uint16_t source_port, uint16_t destination_port) {
    std::vector<uint8_t> bytes(14 + 20 + (protocol == 6 ? 20 : 8), 0);
    bytes[12] = 0x08; bytes[13] = 0x00;             // Ethernet IPv4
    bytes[14] = 0x45; bytes[22] = 64; bytes[23] = protocol;
    bytes[26] = 192; bytes[27] = 168; bytes[28] = 1; bytes[29] = 10;
    bytes[30] = 8; bytes[31] = 8; bytes[32] = 8; bytes[33] = 8;
    const size_t transport = 34;
    bytes[transport] = static_cast<uint8_t>(source_port >> 8);
    bytes[transport + 1] = static_cast<uint8_t>(source_port);
    bytes[transport + 2] = static_cast<uint8_t>(destination_port >> 8);
    bytes[transport + 3] = static_cast<uint8_t>(destination_port);
    if (protocol == 6) bytes[transport + 12] = 0x50; // TCP header length = 20
    return bytes;
}

std::vector<uint8_t> tlsClientHello(const std::string& host) {
    std::vector<uint8_t> body = {0x03, 0x03};
    body.insert(body.end(), 32, 0);
    body.push_back(0);                              // Session id length
    body.insert(body.end(), {0, 2, 0x13, 0x01});    // Cipher suites
    body.insert(body.end(), {1, 0});                // Compression
    const uint16_t ext_len = static_cast<uint16_t>(host.size() + 9);
    body.push_back(static_cast<uint8_t>(ext_len >> 8)); body.push_back(static_cast<uint8_t>(ext_len));
    body.insert(body.end(), {0, 0});
    const uint16_t sni_ext_len = static_cast<uint16_t>(host.size() + 5);
    body.push_back(static_cast<uint8_t>(sni_ext_len >> 8)); body.push_back(static_cast<uint8_t>(sni_ext_len));
    const uint16_t list_len = static_cast<uint16_t>(host.size() + 3);
    body.push_back(static_cast<uint8_t>(list_len >> 8)); body.push_back(static_cast<uint8_t>(list_len));
    body.push_back(0); body.push_back(static_cast<uint8_t>(host.size() >> 8)); body.push_back(static_cast<uint8_t>(host.size()));
    body.insert(body.end(), host.begin(), host.end());
    std::vector<uint8_t> result = {0x16, 0x03, 0x01, 0, static_cast<uint8_t>(body.size() + 4), 0x01,
                                   0, 0, static_cast<uint8_t>(body.size())};
    result.insert(result.end(), body.begin(), body.end());
    return result;
}
}

int main() {
    ParsedPacket parsed;
    check(PacketParser::parse(packet(ipv4Packet(6, 12345, 443)), parsed) && parsed.has_tcp &&
          parsed.src_port == 12345 && parsed.dest_port == 443, "parses valid IPv4 TCP");
    check(PacketParser::parse(packet(ipv4Packet(17, 53000, 53)), parsed) && parsed.has_udp &&
          parsed.dest_port == 53, "parses valid IPv4 UDP");
    check(!PacketParser::parse(packet({0, 1, 2}), parsed), "rejects truncated Ethernet frame");
    auto malformed = ipv4Packet(6, 1, 2); malformed[14] = 0x4F;
    check(!PacketParser::parse(packet(malformed), parsed), "rejects malformed IPv4 header length");

    const auto hello = tlsClientHello("www.example.com");
    check(SNIExtractor::extract(hello.data(), hello.size()) == "www.example.com", "extracts TLS SNI");
    const std::string http = "GET / HTTP/1.1\r\nHost: api.example.com:8080\r\n\r\n";
    check(HTTPHostExtractor::extract(reinterpret_cast<const uint8_t*>(http.data()), http.size()) == "api.example.com", "extracts HTTP Host");
    const std::vector<uint8_t> dns = {0,1,0,0,0,1,0,0,0,0,0,0,3,'w','w','w',7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    check(DNSExtractor::extractQuery(dns.data(), dns.size()) == "www.example.com", "extracts DNS query name");

    RuleManager rules;
    rules.blockDomain("youtube.com");
    check(rules.isDomainBlocked("youtube.com") && rules.isDomainBlocked("www.youtube.com"), "blocks exact domain and subdomain");
    check(!rules.isDomainBlocked("notyoutube.com"), "does not overmatch domain suffix");
    check(sniToAppType("netflix.com") == AppType::NETFLIX, "does not classify netflix.com as Twitter/X");

    FiveTuple forward{0x0A000001, 0x08080808, 12345, 443, 6};
    FiveTuple reverse = forward.reverse();
    ConnectionTracker tracker(0);
    Connection* one = tracker.getOrCreateConnection(forward);
    Connection* two = tracker.getOrCreateConnection(reverse);
    check(one == two && tracker.getActiveCount() == 1, "tracks bidirectional traffic as one flow");
    check(FiveTupleHash{}(forward) == FiveTupleHash{}(reverse), "hashes both flow directions identically");

    std::vector<ThreadSafeQueue<PacketJob>*> queues;
    ThreadSafeQueue<PacketJob> q0, q1;
    queues.push_back(&q0); queues.push_back(&q1);
    LoadBalancer lb(0, queues, 0, 4);
    bool both_local_workers_seen = false;
    for (uint16_t port = 1000; port < 1100; ++port) {
        forward.src_port = port;
        if (lb.selectedFPFor(forward) == 1) { both_local_workers_seen = true; break; }
    }
    check(both_local_workers_seen, "load balancer can select every local worker");

    DPIEngine::Config config;
    config.num_load_balancers = 2;
    config.fps_per_lb = 2;
    DPIEngine engine(config);
    engine.initialize();
    engine.blockApp(AppType::YOUTUBE);
    engine.blockIP("192.168.1.50");
    const std::string output = "dpi_test_filtered.pcap";
    const bool processed = engine.processFile("test_dpi.pcap", output);
    const auto& stats = engine.getStats();
    check(processed && stats.total_packets == 77 && stats.dropped_packets == 6 && stats.forwarded_packets == 71,
          "filters expected packets from deterministic PCAP");
    check(std::filesystem::exists(output) && std::filesystem::file_size(output) > 24, "writes filtered PCAP output");
    std::error_code ignored;
    std::filesystem::remove(output, ignored);

    // Regression: blocked flow stays blocked on FIN+ACK / RST, and non-ClientHello
    // port-443 payload does not lock out SNI extraction on a later packet.
    {
        RuleManager fp_rules;
        fp_rules.blockApp(AppType::YOUTUBE);
        std::vector<PacketAction> actions;
        FastPathProcessor fp(0, &fp_rules, [&](const PacketJob&, PacketAction a) { actions.push_back(a); });
        fp.start();

        const FiveTuple flow{0x0101A8C0, 0x08080808, 54321, 443, 6};
        auto makeJob = [&](uint32_t id, const std::vector<uint8_t>& payload, uint8_t flags) {
            PacketJob j{};
            j.packet_id = id;
            j.tuple = flow;
            j.tcp_flags = flags;
            j.data.resize(54 + payload.size(), 0);
            if (!payload.empty()) {
                std::copy(payload.begin(), payload.end(), j.data.begin() + 54);
            }
            j.payload_offset = 54;
            j.payload_length = payload.size();
            return j;
        };

        // 1. Initial non-ClientHello payload on port 443 should not prevent later SNI classification.
        fp.getInputQueue().push(makeJob(1, {'H', 'I'}, TCPFlags::PSH | TCPFlags::ACK));
        // 2. ClientHello for youtube.com should be extracted and blocked.
        fp.getInputQueue().push(makeJob(2, tlsClientHello("www.youtube.com"), TCPFlags::PSH | TCPFlags::ACK));
        // 3. Subsequent FIN+ACK on the blocked flow must remain dropped.
        fp.getInputQueue().push(makeJob(3, {}, TCPFlags::FIN | TCPFlags::ACK));
        fp.stop();

        check(actions.size() == 3 &&
              actions[0] == PacketAction::FORWARD &&
              actions[1] == PacketAction::DROP &&
              actions[2] == PacketAction::DROP,
              "keeps blocked flow dropped on FIN+ACK and allows deferred SNI extraction");
    }

    std::cout << (failures == 0 ? "All tests passed\n" : "Tests failed\n");
    return failures == 0 ? 0 : 1;
}
