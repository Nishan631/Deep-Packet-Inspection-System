#include "types.h"
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <iostream>
#include <mutex>

namespace DPI {

void logLine(const std::string& msg) {
    static std::mutex log_mutex;
    std::lock_guard<std::mutex> lock(log_mutex);
    std::cout << msg << '\n';
}

namespace {
bool matchesDomain(const std::string& domain, const std::string& suffix) {
    return domain == suffix ||
           (domain.size() > suffix.size() &&
            domain.compare(domain.size() - suffix.size(), suffix.size(), suffix) == 0 &&
            domain[domain.size() - suffix.size() - 1] == '.');
}
}

std::string FiveTuple::toString() const {
    std::ostringstream ss;
    
    // Format IP addresses
    auto formatIP = [](uint32_t ip) {
        std::ostringstream s;
        s << ((ip >> 0) & 0xFF) << "."
          << ((ip >> 8) & 0xFF) << "."
          << ((ip >> 16) & 0xFF) << "."
          << ((ip >> 24) & 0xFF);
        return s.str();
    };
    
    ss << formatIP(src_ip) << ":" << src_port
       << " -> "
       << formatIP(dst_ip) << ":" << dst_port
       << " (" << (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") << ")";
    
    return ss.str();
}

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN:    return "Unknown";
        case AppType::HTTP:       return "HTTP";
        case AppType::HTTPS:      return "HTTPS";
        case AppType::DNS:        return "DNS";
        case AppType::TLS:        return "TLS";
        case AppType::QUIC:       return "QUIC";
        case AppType::GOOGLE:     return "Google";
        case AppType::FACEBOOK:   return "Facebook";
        case AppType::YOUTUBE:    return "YouTube";
        case AppType::TWITTER:    return "Twitter/X";
        case AppType::INSTAGRAM:  return "Instagram";
        case AppType::NETFLIX:    return "Netflix";
        case AppType::AMAZON:     return "Amazon";
        case AppType::MICROSOFT:  return "Microsoft";
        case AppType::APPLE:      return "Apple";
        case AppType::WHATSAPP:   return "WhatsApp";
        case AppType::TELEGRAM:   return "Telegram";
        case AppType::TIKTOK:     return "TikTok";
        case AppType::SPOTIFY:    return "Spotify";
        case AppType::ZOOM:       return "Zoom";
        case AppType::DISCORD:    return "Discord";
        case AppType::GITHUB:     return "GitHub";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default:                  return "Unknown";
    }
}

// Map SNI/domain to application type
AppType sniToAppType(const std::string& sni) {
    if (sni.empty()) return AppType::UNKNOWN;
    
    // Convert to lowercase for matching
    std::string lower_sni = sni;
    std::transform(lower_sni.begin(), lower_sni.end(), lower_sni.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    
    // Check for known patterns
    // Google (including YouTube, which is owned by Google)
    if (matchesDomain(lower_sni, "google.com") || matchesDomain(lower_sni, "gstatic.com") ||
        matchesDomain(lower_sni, "googleapis.com") || matchesDomain(lower_sni, "ggpht.com") ||
        matchesDomain(lower_sni, "gvt1.com")) {
        return AppType::GOOGLE;
    }
    
    // YouTube
    if (matchesDomain(lower_sni, "youtube.com") || matchesDomain(lower_sni, "ytimg.com") ||
        matchesDomain(lower_sni, "youtu.be") || matchesDomain(lower_sni, "yt3.ggpht.com")) {
        return AppType::YOUTUBE;
    }
    
    // Facebook/Meta
    if (matchesDomain(lower_sni, "facebook.com") || matchesDomain(lower_sni, "fbcdn.net") ||
        matchesDomain(lower_sni, "fb.com") || matchesDomain(lower_sni, "fbsbx.com") ||
        matchesDomain(lower_sni, "meta.com")) {
        return AppType::FACEBOOK;
    }
    
    // Instagram (owned by Meta)
    if (matchesDomain(lower_sni, "instagram.com") || matchesDomain(lower_sni, "cdninstagram.com")) {
        return AppType::INSTAGRAM;
    }
    
    // WhatsApp (owned by Meta)
    if (matchesDomain(lower_sni, "whatsapp.com") || matchesDomain(lower_sni, "wa.me")) {
        return AppType::WHATSAPP;
    }
    
    // Twitter/X
    if (matchesDomain(lower_sni, "twitter.com") || matchesDomain(lower_sni, "twimg.com") ||
        matchesDomain(lower_sni, "x.com") || matchesDomain(lower_sni, "t.co")) {
        return AppType::TWITTER;
    }
    
    // Netflix
    if (matchesDomain(lower_sni, "netflix.com") || matchesDomain(lower_sni, "nflxvideo.net") ||
        matchesDomain(lower_sni, "nflximg.net")) {
        return AppType::NETFLIX;
    }
    
    // Amazon
    if (matchesDomain(lower_sni, "amazon.com") || matchesDomain(lower_sni, "amazonaws.com") ||
        matchesDomain(lower_sni, "cloudfront.net")) {
        return AppType::AMAZON;
    }
    
    // Microsoft
    if (matchesDomain(lower_sni, "microsoft.com") || matchesDomain(lower_sni, "msn.com") ||
        matchesDomain(lower_sni, "office.com") || matchesDomain(lower_sni, "azure.com") ||
        matchesDomain(lower_sni, "live.com") || matchesDomain(lower_sni, "outlook.com") ||
        matchesDomain(lower_sni, "bing.com")) {
        return AppType::MICROSOFT;
    }
    
    // Apple
    if (matchesDomain(lower_sni, "apple.com") || matchesDomain(lower_sni, "icloud.com") ||
        matchesDomain(lower_sni, "mzstatic.com") || matchesDomain(lower_sni, "itunes.com")) {
        return AppType::APPLE;
    }
    
    // Telegram
    if (matchesDomain(lower_sni, "telegram.org") || matchesDomain(lower_sni, "t.me")) {
        return AppType::TELEGRAM;
    }
    
    // TikTok
    if (matchesDomain(lower_sni, "tiktok.com") || matchesDomain(lower_sni, "tiktokcdn.com") ||
        matchesDomain(lower_sni, "musical.ly") || matchesDomain(lower_sni, "bytedance.com")) {
        return AppType::TIKTOK;
    }
    
    // Spotify
    if (matchesDomain(lower_sni, "spotify.com") || matchesDomain(lower_sni, "scdn.co")) {
        return AppType::SPOTIFY;
    }
    
    // Zoom
    if (matchesDomain(lower_sni, "zoom.us")) {
        return AppType::ZOOM;
    }
    
    // Discord
    if (matchesDomain(lower_sni, "discord.com") || matchesDomain(lower_sni, "discordapp.com")) {
        return AppType::DISCORD;
    }
    
    // GitHub
    if (matchesDomain(lower_sni, "github.com") || matchesDomain(lower_sni, "githubusercontent.com")) {
        return AppType::GITHUB;
    }
    
    // Cloudflare
    if (matchesDomain(lower_sni, "cloudflare.com")) {
        return AppType::CLOUDFLARE;
    }
    
    // If SNI is present but not recognized, still mark as TLS/HTTPS
    return AppType::HTTPS;
}

} // namespace DPI
