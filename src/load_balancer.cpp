#include "load_balancer.h"
#include <iostream>
#include <chrono>

namespace DPI {

// ============================================================================
// LoadBalancer Implementation
// ============================================================================

LoadBalancer::LoadBalancer(int lb_id,
                           std::vector<ThreadSafeQueue<PacketJob>*> fp_queues,
                           int fp_start_id,
                           int total_fps,
                           size_t queue_size)
    : lb_id_(lb_id),
      fp_start_id_(fp_start_id),
      num_fps_(fp_queues.size()),
      total_fps_(total_fps),
      input_queue_(queue_size),
      fp_queues_(std::move(fp_queues)),
      per_fp_counts_(num_fps_) {
}

LoadBalancer::~LoadBalancer() {
    stop();
}

void LoadBalancer::start() {
    if (running_) return;
    
    running_ = true;
    thread_ = std::thread(&LoadBalancer::run, this);
    
    logLine("[LB" + std::to_string(lb_id_) + "] Started (serving FP" +
            std::to_string(fp_start_id_) + "-FP" +
            std::to_string(fp_start_id_ + num_fps_ - 1) + ")");
}

void LoadBalancer::closeInput() {
    input_queue_.close();
}

void LoadBalancer::join() {
    if (thread_.joinable()) {
        thread_.join();
    }
}

void LoadBalancer::stop() {
    closeInput();
    join();
}

void LoadBalancer::run() {
    while (true) {
        auto job_opt = input_queue_.pop();
        if (!job_opt) break;  // Input is closed and fully drained.

        packets_received_++;
        const int fp_index = selectFP(job_opt->tuple);
        fp_queues_[fp_index]->push(std::move(*job_opt));
        packets_dispatched_++;
        per_fp_counts_[fp_index]++;
    }

    // This LB exclusively owns this subset of FP queues, so it can signal the
    // next pipeline stage once every accepted packet has been handed off.
    for (auto* queue : fp_queues_) {
        queue->close();
    }
    running_ = false;
    logLine("[LB" + std::to_string(lb_id_) + "] Stopped");
}

int LoadBalancer::selectFP(const FiveTuple& tuple) const {
    // Hash the five-tuple and map to one of our FPs
    FiveTupleHash hasher;
    size_t hash = hasher(tuple);
    // LBManager chooses an LB from the global FP index. This second mapping
    // selects that FP's local index, avoiding the old hash%2/hash%2 collapse.
    return (hash % total_fps_) % num_fps_;
}

int LoadBalancer::selectedFPFor(const FiveTuple& tuple) const {
    return selectFP(tuple);
}

LoadBalancer::LBStats LoadBalancer::getStats() const {
    LBStats stats;
    stats.packets_received = packets_received_.load();
    stats.packets_dispatched = packets_dispatched_.load();
    
    stats.per_fp_packets = per_fp_counts_;
    
    return stats;
}

// ============================================================================
// LBManager Implementation
// ============================================================================

LBManager::LBManager(int num_lbs, int fps_per_lb,
                     std::vector<ThreadSafeQueue<PacketJob>*> fp_queues,
                     size_t queue_size)
    : fps_per_lb_(fps_per_lb) {
    
    // Create load balancers, each handling a subset of FPs
    for (int lb_id = 0; lb_id < num_lbs; lb_id++) {
        std::vector<ThreadSafeQueue<PacketJob>*> lb_fp_queues;
        int fp_start = lb_id * fps_per_lb;
        
        for (int i = 0; i < fps_per_lb; i++) {
            lb_fp_queues.push_back(fp_queues[fp_start + i]);
        }
        
        lbs_.push_back(std::make_unique<LoadBalancer>(lb_id, lb_fp_queues, fp_start,
                                                       num_lbs * fps_per_lb, queue_size));
    }
    
    std::cout << "[LBManager] Created " << num_lbs << " load balancers, "
              << fps_per_lb << " FPs each\n";
}

LBManager::~LBManager() {
    stopAll();
}

void LBManager::startAll() {
    for (auto& lb : lbs_) {
        lb->start();
    }
}

void LBManager::stopAll() {
    closeInputs();
    joinAll();
}

void LBManager::closeInputs() {
    for (auto& lb : lbs_) {
        lb->closeInput();
    }
}

void LBManager::joinAll() {
    for (auto& lb : lbs_) {
        lb->join();
    }
}

LoadBalancer& LBManager::getLBForPacket(const FiveTuple& tuple) {
    // First level of load balancing: select LB based on hash
    FiveTupleHash hasher;
    size_t hash = hasher(tuple);
    const size_t global_fp = hash % (lbs_.size() * static_cast<size_t>(fps_per_lb_));
    const int lb_index = static_cast<int>(global_fp / fps_per_lb_);
    return *lbs_[lb_index];
}

LBManager::AggregatedStats LBManager::getAggregatedStats() const {
    AggregatedStats stats = {0, 0};
    
    for (const auto& lb : lbs_) {
        auto lb_stats = lb->getStats();
        stats.total_received += lb_stats.packets_received;
        stats.total_dispatched += lb_stats.packets_dispatched;
    }
    
    return stats;
}

} // namespace DPI
