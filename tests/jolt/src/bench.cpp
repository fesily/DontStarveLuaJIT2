#include "run.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "driver.hpp"
#include "scenario.hpp"

namespace jolt_proto {
namespace {

    struct StepRecord {
        uint64_t step = 0;
        FrameReport report;
    };

    struct Totals {
        double input_us = 0.0;
        double update_us = 0.0;
        double extract_us = 0.0;
        double merge_us = 0.0;
        double commit_motion_us = 0.0;
        double commit_contact_us = 0.0;
        double total_us = 0.0;
        uint64_t substeps = 0;
        uint64_t motions_committed = 0;
        uint64_t motions_skipped = 0;
        uint64_t contacts_processed = 0;
        uint64_t contacts_skipped = 0;
        uint64_t callbacks_invoked = 0;
        uint64_t motions_total = 0;
        uint64_t contacts_total = 0;
        uint64_t growths_total = 0;
        uint32_t buffer_peak_max = 0;
        uint32_t extract_threads_max = 0;
        uint32_t contact_threads_max = 0;
        uint32_t active_min = UINT32_MAX;
        uint32_t active_max = 0;
        uint32_t tasks_min = UINT32_MAX;
        uint32_t tasks_max = 0;
    };

    void printHash(std::ostream &out, uint64_t value) {
        out << '"' << std::hex << std::setw(16) << std::setfill('0') << value << std::dec
            << std::setfill(' ') << '"';
    }

    const char *boolText(bool value) { return value ? "true" : "false"; }

}  // namespace

    int runBench(const BenchOptions &options) {
        Scenario scenario(options.scenario, options.seed, options.count);
        const ScenarioInfo &info = scenario.info();

        uint32_t threadBudget = options.threads == 0 ? 1 : options.threads;
        bool parallelExtract = false;
        if (options.config == "J1") {
            threadBudget = 1;
            parallelExtract = false;
        } else if (options.config == "JN" || options.config == "auto" || options.config == "fast") {
            parallelExtract = false;
        } else if (options.config == "JN+") {
            parallelExtract = true;
        } else {
            std::fprintf(stderr, "unknown config '%s' (expected J1, JN, JN+, auto, fast)\n", options.config.c_str());
            return 2;
        }

        auto config = scenario.backendConfig(threadBudget, parallelExtract);
        if (options.mode == "physics") config.pipeline = Pipeline::Physics;
        else if (options.mode == "collect") config.pipeline = Pipeline::Collect;
        else if (options.mode == "extract") config.pipeline = Pipeline::Extract;
        else if (options.mode == "merge") config.pipeline = Pipeline::Merge;
        else if (options.mode == "consume") config.pipeline = Pipeline::Consume;
        else if (options.mode != "hash") return 2;
        config.subscription_percent = options.subscription;
        config.fastPromotion = options.config == "fast";
        config.adaptive = options.config == "auto" || config.fastPromotion;
        WorldDriver driver(config, info.max_entities);
        scenario.setup(driver);

        // Apply creation commands before warmup; the zero-substep update is not timed.
        FrameReport init = driver.step(0.0f, 1, info.fixed_dt);
        if (init.status != StepStatus::Ok || init.stats.invalid_commands || init.stats.alive_bodies != driver.aliveEntities()) {
            std::fprintf(stderr, "initial step failed: %s\n", init.error.c_str());
            return 3;
        }

        const float timeStep = info.fixed_dt * float(info.fixed_substeps);
        const uint32_t maxSubsteps = std::max<uint32_t>(info.fixed_substeps, 8);

        for (uint64_t stepIndex = 0; stepIndex < options.warmup; ++stepIndex) {
            scenario.beforeStep(driver, stepIndex);
            FrameReport report = driver.step(timeStep, maxSubsteps, info.fixed_dt);
            if (report.status != StepStatus::Ok || report.stats.invalid_commands) {
                std::fprintf(stderr, "warmup step %llu failed: %s\n",
                             (unsigned long long)stepIndex, report.error.c_str());
                return 4;
            }
        }

        std::vector<StepRecord> records;
        records.reserve(options.sample);
        Totals totals;
        bool all_ok = true;
        bool caller_thread_only = true;
        bool pending_tasks_zero = true;
        bool capacity_ok = true;
        bool motions_seen = false;
        bool contacts_seen = false;

        const auto cpuStart = std::clock();
        const auto loopStart = std::chrono::steady_clock::now();
        for (uint64_t i = 0; i < options.sample; ++i) {
            const uint64_t stepIndex = uint64_t(options.warmup) + i;
            scenario.beforeStep(driver, stepIndex);
            FrameReport report = driver.step(timeStep, maxSubsteps, info.fixed_dt);
            if (report.status != StepStatus::Ok || report.stats.invalid_commands ||
                report.stats.alive_bodies != driver.aliveEntities()) {
                all_ok = false;
                std::fprintf(stderr, "sample step %llu failed: %s\n",
                             (unsigned long long)stepIndex,
                             report.error.empty() ? stepStatusName(report.status) : report.error.c_str());
                break;
            }
            records.push_back({stepIndex, report});

            totals.input_us += report.timing.input_us;
            totals.update_us += report.timing.update_us;
            totals.extract_us += report.timing.extract_us;
            totals.merge_us += report.timing.merge_us;
            totals.commit_motion_us += report.commit_motion_us;
            totals.commit_contact_us += report.commit_contact_us;
            totals.total_us += report.total_us;
            totals.substeps += report.actual_substeps;
            totals.motions_committed += report.consumer.motions_committed;
            totals.motions_skipped += report.consumer.motions_skipped;
            totals.contacts_processed += report.consumer.contacts_processed;
            totals.contacts_skipped += report.consumer.contacts_skipped;
            totals.callbacks_invoked += report.consumer.callbacks_invoked;
            totals.motions_total += report.stats.motions;
            totals.contacts_total += report.stats.contacts;
            totals.growths_total += report.stats.growths;
            totals.buffer_peak_max = std::max(totals.buffer_peak_max, report.stats.buffer_peak);
            totals.extract_threads_max = std::max(totals.extract_threads_max, report.stats.extract_threads);
            totals.contact_threads_max = std::max(totals.contact_threads_max, report.stats.contact_threads);
            totals.active_min = std::min(totals.active_min, report.stats.active_bodies);
            totals.active_max = std::max(totals.active_max, report.stats.active_bodies);
            totals.tasks_min = std::min(totals.tasks_min, report.stats.tasks);
            totals.tasks_max = std::max(totals.tasks_max, report.stats.tasks);
            caller_thread_only = caller_thread_only && report.consumer.caller_thread_only;
            pending_tasks_zero = pending_tasks_zero && report.stats.pending_tasks == 0;
            if (config.pipeline >= Pipeline::Merge)
                capacity_ok &= report.stats.contacts == report.stats.buffer_peak &&
                               report.stats.motions == report.stats.alive_bodies;
            if (config.pipeline >= Pipeline::Consume)
                capacity_ok &= report.stats.contacts == report.consumer.contacts_processed &&
                               report.stats.motions == report.consumer.motions_committed;
            motions_seen = motions_seen || report.consumer.motions_committed > 0;
            contacts_seen = contacts_seen || report.consumer.contacts_processed > 0;
        }
        const auto loopEnd = std::chrono::steady_clock::now();
        const auto cpuEnd = std::clock();
        if (totals.active_min == UINT32_MAX) totals.active_min = 0;
        if (totals.tasks_min == UINT32_MAX) totals.tasks_min = 0;

        std::ostringstream out;
        out << std::fixed << std::setprecision(3);
        out << "{\n";
        out << "  \"kind\": \"bench\",\n";
        out << "  \"loop_wall_us\": " << std::chrono::duration<double, std::micro>(loopEnd - loopStart).count() << ",\n";
        out << "  \"loop_cpu_us\": " << (cpuStart == std::clock_t(-1) || cpuEnd == std::clock_t(-1) ? -1.0 :
                1.0e6 * double(cpuEnd - cpuStart) / CLOCKS_PER_SEC) << ",\n";
        out << "  \"mode\": \"" << options.mode << "\",\n";
        out << "  \"subscription\": " << options.subscription << ",\n";
        out << "  \"scenario\": \"" << options.scenario << "\",\n";
        out << "  \"config\": \"" << options.config << "\",\n";
        out << "  \"round\": " << options.round << ",\n";
        out << "  \"seed\": " << options.seed << ",\n";
        out << "  \"thread_budget\": " << threadBudget << ",\n";
        out << "  \"jolt_worker_threads\": " << (threadBudget > 1 ? threadBudget - 1 : 0) << ",\n";
        out << "  \"parallel_extract\": " << boolText(parallelExtract) << ",\n";
        out << "  \"warmup\": " << options.warmup << ",\n";
        out << "  \"sample\": " << options.sample << ",\n";
        out << std::setprecision(6) << "  \"fixed_dt\": " << info.fixed_dt << ",\n";
        out << std::setprecision(3);
        out << "  \"outer_substeps\": " << info.fixed_substeps << ",\n";
        out << "  \"steps\": [\n";
        for (size_t i = 0; i < records.size(); ++i) {
            const StepRecord &record = records[i];
            const FrameReport &r = record.report;
            out << "    {\"step\":" << record.step
                << ",\"substeps\":" << r.actual_substeps
                << ",\"tasks\":" << r.stats.tasks
                << ",\"alive\":" << r.stats.alive_bodies
                << ",\"active\":" << r.stats.active_bodies
                << ",\"update_budget\":" << r.stats.update_budget
                << ",\"physical_points\":" << r.stats.physical_points
                << ",\"commands\":" << r.stats.commands
                << ",\"motions\":" << r.stats.motions
                << ",\"contacts\":" << r.stats.contacts
                << ",\"buffer_peak\":" << r.stats.buffer_peak
                << ",\"growths\":" << r.stats.growths
                << ",\"extract_threads\":" << r.stats.extract_threads
                << ",\"contact_threads\":" << r.stats.contact_threads
                << ",\"pending_tasks\":" << r.stats.pending_tasks
                << ",\"input_us\":" << r.timing.input_us
                << ",\"update_us\":" << r.timing.update_us
                << ",\"gather_us\":" << r.timing.gather_us
                << ",\"extract_us\":" << r.timing.extract_us
                << ",\"merge_us\":" << r.timing.merge_us
                << ",\"commit_motion_us\":" << r.commit_motion_us
                << ",\"commit_contact_us\":" << r.commit_contact_us
                << ",\"total_us\":" << r.total_us
                << ",\"motions_committed\":" << r.consumer.motions_committed
                << ",\"motions_skipped\":" << r.consumer.motions_skipped
                << ",\"contacts_processed\":" << r.consumer.contacts_processed
                << ",\"contacts_skipped\":" << r.consumer.contacts_skipped
                << ",\"motion_hash\":";
            printHash(out, r.motion_hash);
            out << ",\"contact_hash\":";
            printHash(out, r.contact_hash);
            out << "}" << (i + 1 == records.size() ? "" : ",") << "\n";
        }
        out << "  ],\n";
        const double commitRatio = totals.total_us > 0.0
                                           ? (totals.commit_motion_us + totals.commit_contact_us) / totals.total_us
                                           : 0.0;
        out << "  \"totals\": {";
        out << "\"input_us\":" << totals.input_us
            << ",\"update_us\":" << totals.update_us
            << ",\"extract_us\":" << totals.extract_us
            << ",\"merge_us\":" << totals.merge_us
            << ",\"commit_motion_us\":" << totals.commit_motion_us
            << ",\"commit_contact_us\":" << totals.commit_contact_us
            << ",\"total_us\":" << totals.total_us
            << ",\"commit_ratio\":" << commitRatio
            << ",\"substeps\":" << totals.substeps
            << ",\"motions_committed\":" << totals.motions_committed
            << ",\"motions_skipped\":" << totals.motions_skipped
            << ",\"contacts_processed\":" << totals.contacts_processed
            << ",\"contacts_skipped\":" << totals.contacts_skipped
            << ",\"callbacks_invoked\":" << totals.callbacks_invoked
            << ",\"motions_total\":" << totals.motions_total
            << ",\"contacts_total\":" << totals.contacts_total
            << ",\"growths_total\":" << totals.growths_total
            << ",\"buffer_peak_max\":" << totals.buffer_peak_max
            << ",\"extract_threads_max\":" << totals.extract_threads_max
            << ",\"contact_threads_max\":" << totals.contact_threads_max
            << ",\"active_min\":" << totals.active_min
            << ",\"active_max\":" << totals.active_max
            << ",\"tasks_min\":" << totals.tasks_min
            << ",\"tasks_max\":" << totals.tasks_max
            << "},\n";
        out << "  \"checks\": {";
        out << "\"all_steps_ok\":" << boolText(all_ok)
            << ",\"motions_consumed\":" << boolText(motions_seen)
            << ",\"contacts_consumed\":" << boolText(contacts_seen)
            << ",\"caller_thread_only\":" << boolText(caller_thread_only)
            << ",\"pending_tasks_zero\":" << boolText(pending_tasks_zero)
            << ",\"capacity_ok\":" << boolText(capacity_ok)
            << ",\"sample_steps\":" << records.size()
            << "}\n";
        out << "}\n";
        std::cout << out.str();
        return (all_ok && caller_thread_only && pending_tasks_zero && capacity_ok) ? 0 : 5;
    }

}  // namespace jolt_proto
