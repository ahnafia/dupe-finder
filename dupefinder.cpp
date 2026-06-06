/*  dupefinder — find duplicate files by SHA-256 content hash
 *  Platform: macOS (uses CommonCrypto, pre-installed)
 *  Build:    clang++ -std=c++17 -O2 -o dupefinder dupefinder.cpp
 */

#include <iostream>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <map>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <functional>
#include <algorithm>
#include <cstdint>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <cstdlib>
#include <atomic>

#include <sys/ioctl.h>
#include <unistd.h>
#include <CommonCrypto/CommonDigest.h>

namespace fs = std::filesystem;
using Clock  = std::chrono::steady_clock;

// ── Color (all start as "" and are set only when stdout is a TTY) ─────────────

static bool TTY = false;

static const char* RST  = "";
static const char* BLD  = "";
static const char* DIM  = "";
static const char* CYN  = "";
static const char* GRN  = "";
static const char* YEL  = "";
static const char* bCYN = "";
static const char* bWHT = "";
static const char* bYEL = "";
static const char* bRED = "";
static const char* bGRN = "";

static void enable_color() {
    RST  = "\033[0m";
    BLD  = "\033[1m";
    DIM  = "\033[2m";
    CYN  = "\033[36m";
    GRN  = "\033[32m";
    YEL  = "\033[33m";
    bCYN = "\033[96m";
    bWHT = "\033[97m";
    bYEL = "\033[93m";
    bRED = "\033[91m";
    bGRN = "\033[92m";
}

// ── Terminal geometry ─────────────────────────────────────────────────────────

static int term_width() {
    struct winsize w;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) == 0 && w.ws_col > 20)
        return static_cast<int>(w.ws_col);
    return 80;
}

// Repeat a single-display-column string n times.
static std::string rep(const char* s, int n) {
    std::string r;
    for (int i = 0; i < n; ++i) r += s;
    return r;
}

// ── Thread Pool ───────────────────────────────────────────────────────────────

class ThreadPool {
public:
    explicit ThreadPool(size_t n);
    ~ThreadPool();
    template <class F> void enqueue(F&& f);
    void wait_all();

private:
    std::vector<std::thread>          workers_;
    std::queue<std::function<void()>> tasks_;
    std::mutex                        mu_;
    std::condition_variable           cv_task_, cv_idle_;
    size_t                            busy_ = 0;
    bool                              stop_ = false;
};

ThreadPool::ThreadPool(size_t n) {
    for (size_t i = 0; i < n; ++i)
        workers_.emplace_back([this] {
            while (true) {
                std::function<void()> f;
                {
                    std::unique_lock<std::mutex> lk(mu_);
                    cv_task_.wait(lk, [this]{ return stop_ || !tasks_.empty(); });
                    if (stop_ && tasks_.empty()) return;
                    f = std::move(tasks_.front()); tasks_.pop();
                    ++busy_;
                }
                f();
                { std::lock_guard<std::mutex> lk(mu_); --busy_; }
                cv_idle_.notify_all();
            }
        });
}

ThreadPool::~ThreadPool() {
    { std::lock_guard<std::mutex> lk(mu_); stop_ = true; }
    cv_task_.notify_all();
    for (auto& w : workers_) w.join();
}

template <class F> void ThreadPool::enqueue(F&& f) {
    { std::lock_guard<std::mutex> lk(mu_); tasks_.emplace(std::forward<F>(f)); }
    cv_task_.notify_one();
}

void ThreadPool::wait_all() {
    std::unique_lock<std::mutex> lk(mu_);
    cv_idle_.wait(lk, [this]{ return tasks_.empty() && busy_ == 0; });
}

// ── SHA-256 via CommonCrypto ──────────────────────────────────────────────────

static std::string sha256_hex(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    CC_SHA256_CTX ctx; CC_SHA256_Init(&ctx);
    char buf[65536];
    while (true) {
        f.read(buf, sizeof buf);
        auto n = f.gcount();
        if (n > 0) CC_SHA256_Update(&ctx, buf, static_cast<CC_LONG>(n));
        if (!f) break;
    }
    if (f.bad()) return {};
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (auto b : digest) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

// ── Formatting ────────────────────────────────────────────────────────────────

static std::string human_size(uintmax_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024.0 && u < 4) { v /= 1024.0; ++u; }
    std::ostringstream oss;
    if (u == 0) oss << bytes << " B";
    else        oss << std::fixed << std::setprecision(1) << v << ' ' << units[u];
    return oss.str();
}

// ── UI ────────────────────────────────────────────────────────────────────────

static void print_header(const fs::path& root) {
    int W = term_width();
    std::string t1 = "  DUPEFINDER";
    std::string t2 = "  SHA-256 Duplicate File Scanner";
    int p1 = std::max(0, W - 2 - (int)t1.size());
    int p2 = std::max(0, W - 2 - (int)t2.size());

    std::cout
        << CYN << BLD << "╔" << rep("═", W - 2) << "╗\n"
        << "║" << bWHT << t1 << rep(" ", p1) << CYN << "║\n"
        << "║" << DIM  << t2 << rep(" ", p2) << CYN << BLD << "║\n"
        << "╚" << rep("═", W - 2) << "╝" << RST << "\n\n"
        << DIM << "  Scanning: " << RST << bCYN << root.string() << RST << "\n\n";
}

static void print_spinner(const char* msg, size_t count, int frame) {
    if (!TTY) return;
    const char* spin[] = {"|", "/", "-", "\\"};
    std::cout << "\r  " << CYN << spin[frame & 3] << RST
              << "  " << msg << "  " << bYEL << count << RST << " files…"
              << std::flush;
}

static void print_progress(const char* label, size_t done, size_t total) {
    if (!TTY) return;
    int W  = term_width();
    int lw = static_cast<int>(std::string(label).size());
    int bw = std::max(4, W - lw - 22);
    int fi = total ? static_cast<int>(static_cast<double>(done) / total * bw) : 0;
    int em = bw - fi;
    int pc = total ? static_cast<int>(static_cast<double>(done) / total * 100) : 0;

    std::cout << "\r  " << DIM << label << RST << "  "
              << CYN << "[" << bCYN << rep("█", fi) << DIM << rep("░", em) << CYN << "]" << RST
              << "  " << BLD << bWHT << pc << "%" << RST
              << "  " << DIM << "(" << done << "/" << total << ")" << RST
              << std::flush;
}

static void clear_line() {
    if (!TTY) return;
    std::cout << "\r" << rep(" ", term_width()) << "\r" << std::flush;
}

static void print_group(size_t gnum, size_t gtotal,
                        const std::vector<fs::path>& paths,
                        uintmax_t file_sz, const std::string& hash) {
    int W = term_width();
    uintmax_t rec = static_cast<uintmax_t>(paths.size() - 1) * file_sz;

    const char* gc = bGRN;
    if      (rec >= 100ULL * 1024 * 1024) gc = bRED;
    else if (rec >=  10ULL * 1024 * 1024) gc = YEL;
    else if (rec >=         1024 * 1024)  gc = bYEL;

    // ── Top border with label ─────────────────────────────────────────────────
    std::ostringstream lbl;
    lbl << " Group " << gnum << " of " << gtotal << " ";
    std::string lbl_s = lbl.str();
    int filler = std::max(0, W - 4 - (int)lbl_s.size());

    std::cout << gc << BLD << "┌─" << lbl_s << rep("─", filler) << RST << "\n";

    // ── Stats row ─────────────────────────────────────────────────────────────
    std::cout << DIM << "│" << RST << "  "
              << BLD << paths.size() << " copies" << RST
              << DIM << "  ·  " << RST
              << human_size(file_sz) << " each"
              << DIM << "  ·  " << RST
              << gc << BLD << human_size(rec) << " recoverable" << RST << "\n";

    // ── Hash row ──────────────────────────────────────────────────────────────
    std::cout << DIM << "│  SHA-256: " << hash.substr(0, 16) << "…" << RST << "\n";

    // ── Divider ───────────────────────────────────────────────────────────────
    std::cout << DIM << "├" << rep("─", W - 2) << RST << "\n";

    // ── File paths ────────────────────────────────────────────────────────────
    for (size_t i = 0; i < paths.size(); ++i) {
        std::string ps = paths[i].string();
        int max_w = W - 7;
        if (max_w > 10 && (int)ps.size() > max_w)
            ps = "…" + ps.substr(ps.size() - (max_w - 1));

        const char* bcol   = (i == 0) ? bGRN : DIM;
        const char* bullet = (i == 0) ? "●" : "○"; // ● or ○

        std::cout << DIM << "│" << RST << "  "
                  << bcol << bullet << RST << "  " << ps << "\n";
    }

    // ── Bottom border ─────────────────────────────────────────────────────────
    std::cout << DIM << "└" << rep("─", W - 2) << RST << "\n\n";
}

// ── Main ──────────────────────────────────────────────────────────────────────

int main(int argc, char* argv[]) {
    TTY = isatty(STDOUT_FILENO);
    if (TTY) enable_color();

    fs::path root;
    if (argc > 1) root = argv[1];
    else {
        const char* home = std::getenv("HOME");
        root = home ? fs::path(home) / "Downloads" : fs::current_path();
    }

    std::error_code ec;
    auto canonical = fs::canonical(root, ec);
    if (ec || !fs::is_directory(canonical, ec)) {
        std::cerr << "Error: '" << root << "' is not an accessible directory.\n";
        return 1;
    }

    print_header(canonical);

    // ── 1. Walk directory, group regular files by size ────────────────────────
    std::map<uintmax_t, std::vector<fs::path>> by_size;
    size_t total = 0;
    int spin = 0;

    {
        auto it = fs::recursive_directory_iterator(
            canonical, fs::directory_options::skip_permission_denied, ec);
        if (ec) { std::cerr << "Error: " << ec.message() << "\n"; return 1; }

        for (; it != fs::end(it); it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            const auto& e = *it;
            std::error_code e2;
            if (e.is_symlink(e2) || e2)        { e2.clear(); continue; }
            if (!e.is_regular_file(e2) || e2)  { e2.clear(); continue; }
            auto sz = e.file_size(e2);
            if (e2 || sz == 0) { e2.clear(); continue; }
            by_size[sz].push_back(e.path());
            ++total;
            if (total % 100 == 0) print_spinner("Indexing", total, ++spin);
        }
        print_spinner("Indexing", total, spin);
    }
    clear_line();

    std::cout << "  " << bGRN << "✓" << RST << "  Found "
              << BLD << total << RST << " file(s).\n";

    if (total == 0) {
        std::cout << "\n  No files found.\n";
        return 0;
    }

    // ── 2. Only size groups with ≥ 2 files can contain duplicates ─────────────
    std::vector<fs::path> cands;
    for (auto& [sz, paths] : by_size)
        if (paths.size() >= 2)
            for (auto& p : paths) cands.push_back(p);

    if (cands.empty()) {
        std::cout << "\n  " << GRN << "No duplicates" << RST
                  << " — all files have unique sizes.\n";
        return 0;
    }
    std::cout << "  " << DIM << "→" << RST << "  " << cands.size()
              << " file(s) share a size — hashing content…\n\n";

    // ── 3. Hash candidates in parallel ────────────────────────────────────────
    const size_t nth = std::max(1u, std::thread::hardware_concurrency());

    struct FR { fs::path path; uintmax_t size; std::string hash; };
    std::vector<FR> results(cands.size());
    std::mutex warn_mu;
    std::atomic<size_t> done{0};

    auto t0 = Clock::now();
    {
        ThreadPool pool(nth);
        for (size_t i = 0; i < cands.size(); ++i)
            pool.enqueue([&, i] {
                const auto& p = cands[i];
                std::error_code e2;
                auto sz = fs::file_size(p, e2);
                auto h  = sha256_hex(p);
                if (h.empty() || e2) {
                    std::lock_guard<std::mutex> lk(warn_mu);
                    std::cerr << "Warning: skipping '" << p << "'\n";
                } else {
                    results[i] = {p, sz, std::move(h)};
                }
                ++done;
            });

        if (TTY) {
            size_t last = SIZE_MAX;
            while (true) {
                size_t d = done.load();
                if (d != last) { print_progress("Hashing", d, cands.size()); last = d; }
                if (d >= cands.size()) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        }
        pool.wait_all();
    }
    clear_line();

    double elapsed = std::chrono::duration<double>(Clock::now() - t0).count();
    std::cout << "  " << bGRN << "✓" << RST << "  Hashed "
              << BLD << cands.size() << RST << " file(s) in "
              << std::fixed << std::setprecision(2) << elapsed << "s"
              << "  " << DIM << "(" << nth << " thread(s))" << RST << ".\n\n";

    // ── 4. Group by hash ──────────────────────────────────────────────────────
    std::unordered_map<std::string, std::vector<size_t>> by_hash;
    for (size_t i = 0; i < results.size(); ++i)
        if (!results[i].hash.empty())
            by_hash[results[i].hash].push_back(i);

    // ── 5. Collect duplicate groups ───────────────────────────────────────────
    struct Group { std::string hash; std::vector<size_t> idxs; uintmax_t rec; };
    std::vector<Group> groups;
    uintmax_t total_rec = 0;

    for (auto& [h, idxs] : by_hash) {
        if (idxs.size() < 2) continue;
        uintmax_t rec = static_cast<uintmax_t>(idxs.size() - 1) * results[idxs[0]].size;
        total_rec += rec;
        groups.push_back({h, idxs, rec});
    }

    if (groups.empty()) {
        std::cout << "  " << GRN << "No duplicates" << RST
                  << " — size-matched files all have unique content.\n";
        return 0;
    }

    // Sort by recoverable space descending
    std::sort(groups.begin(), groups.end(), [](const auto& a, const auto& b) {
        return a.rec > b.rec;
    });

    // ── 6. Summary banner ─────────────────────────────────────────────────────
    int W = term_width();
    std::cout << YEL << BLD << rep("═", W) << RST << "\n"
              << "  " << BLD << groups.size() << " duplicate group(s) found" << RST
              << "   Total recoverable: " << bRED << BLD << human_size(total_rec) << RST << "\n"
              << YEL << BLD << rep("═", W) << RST << "\n\n";

    // ── 7. Print each group ───────────────────────────────────────────────────
    for (size_t g = 0; g < groups.size(); ++g) {
        const auto& grp = groups[g];
        uintmax_t sz = results[grp.idxs[0]].size;

        auto sidxs = grp.idxs;
        std::sort(sidxs.begin(), sidxs.end(), [&](size_t a, size_t b) {
            return results[a].path < results[b].path;
        });

        std::vector<fs::path> paths;
        for (auto i : sidxs) paths.push_back(results[i].path);

        print_group(g + 1, groups.size(), paths, sz, grp.hash);
    }

    // ── 8. Footer ─────────────────────────────────────────────────────────────
    std::cout << DIM << rep("─", W) << RST << "\n"
              << "  Remove all but one copy per group to recover "
              << BLD << bRED << human_size(total_rec) << RST << ".\n\n";

    return 0;
}
