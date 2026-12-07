// File-input driver around the real strfry CLI (build/main.cpp compiled with -Dmain=strfry_main).
//
//   strfry_driver import <file>   `strfry import --no-verify`  with <file> on stdin (JSONL events)
//   strfry_driver fried  <file>   `strfry import --fried`      with <file> on stdin (JSONL + packed hex)
//   strfry_driver scan   <file>   `strfry scan <contents of file>` against a DB seeded with fixed events
//   strfry_driver relay  <file>   `strfry relay` (in-process, 127.0.0.1, seeded DB): each line of <file> is
//                                 sent as one WebSocket text frame (EVENT/REQ/COUNT/CLOSE/AUTH/NEG-*),
//                                 followed by a REQ "__end"; the run ends at its EOSE or when the relay
//                                 closes the connection
//   strfry_driver config <file>   `strfry --config <file> info` (golpe/taocpp config loader); the DB path
//                                 and map size are forced with --set so the input cannot move the DB
//
// Each run gets a fresh LMDB database in a new mkdtemp() dir under $TMPDIR (removed at exit), with a
// generated config, so every input's result depends only on that input.
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <csignal>
#include <ftw.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

int strfry_main(int argc, char **argv);

static std::string g_dir;

static int rm_cb(const char *p, const struct stat *, int, struct FTW *) { return remove(p); }
static void cleanup() { if (!g_dir.empty()) nftw(g_dir.c_str(), rm_cb, 16, FTW_DEPTH | FTW_PHYS); }

// Seed events for the scan mode: varied kinds, tags (incl. empty values), replaceable/param events.
static const char *SEED_EVENTS =
    R"({"id":"0000000000000000000000000000000000000000000000000000000000000001","pubkey":"aa00000000000000000000000000000000000000000000000000000000000001","created_at":1700000001,"kind":1,"tags":[["t","nostr"],["e","0000000000000000000000000000000000000000000000000000000000000002"]],"content":"hello","sig":"00"})" "\n"
    R"({"id":"0000000000000000000000000000000000000000000000000000000000000002","pubkey":"aa00000000000000000000000000000000000000000000000000000000000002","created_at":1700000002,"kind":1,"tags":[["t",""],["p","aa00000000000000000000000000000000000000000000000000000000000001"]],"content":"world","sig":"00"})" "\n"
    R"({"id":"0000000000000000000000000000000000000000000000000000000000000003","pubkey":"aa00000000000000000000000000000000000000000000000000000000000001","created_at":1700000003,"kind":0,"tags":[],"content":"{\"name\":\"x\"}","sig":"00"})" "\n"
    R"({"id":"0000000000000000000000000000000000000000000000000000000000000004","pubkey":"aa00000000000000000000000000000000000000000000000000000000000003","created_at":1700000004,"kind":30023,"tags":[["d","article"],["t","nostr"],["a","30023:aa00000000000000000000000000000000000000000000000000000000000003:article"]],"content":"long","sig":"00"})" "\n"
    R"({"id":"0000000000000000000000000000000000000000000000000000000000000005","pubkey":"aa00000000000000000000000000000000000000000000000000000000000002","created_at":1700000005,"kind":7,"tags":[["e","0000000000000000000000000000000000000000000000000000000000000001"],["k","1"]],"content":"+","sig":"00"})" "\n"
    R"({"id":"0000000000000000000000000000000000000000000000000000000000000006","pubkey":"aa00000000000000000000000000000000000000000000000000000000000003","created_at":1700000006,"kind":5,"tags":[["e","0000000000000000000000000000000000000000000000000000000000000002"]],"content":"","sig":"00"})" "\n";

static int run_strfry(std::vector<std::string> args) {
    std::vector<char *> argv;
    for (auto &a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    return strfry_main((int)args.size(), argv.data());
}

static bool seed_db(const std::vector<std::string> &base) {
    // Seed the DB in a child process (strfry keeps its LMDB env and threads process-global).
    std::string seeds = g_dir + "/seed.jsonl";
    FILE *f = fopen(seeds.c_str(), "w");
    if (!f) { perror("fopen seeds"); return false; }
    fputs(SEED_EVENTS, f);
    fclose(f);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return false; }
    if (pid == 0) {
        int fd = open(seeds.c_str(), O_RDONLY);
        if (fd < 0) _exit(2);
        dup2(fd, 0);
        close(fd);
        std::vector<std::string> a = base;
        a.push_back("import");
        a.push_back("--no-verify");
        fflush(nullptr);
        _exit(run_strfry(a));
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { fprintf(stderr, "seeding the DB failed\n"); return false; }
    return true;
}

static bool write_all(int fd, const std::string &b) {
    size_t off = 0;
    while (off < b.size()) {
        ssize_t n = write(fd, b.data() + off, b.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

// One client->server text frame, FIN set, all-zero masking key (payload stays plain text).
static std::string ws_frame(const std::string &payload) {
    std::string f;
    f.push_back((char)0x81);
    size_t n = payload.size();
    if (n < 126) {
        f.push_back((char)(0x80 | n));
    } else if (n < 65536) {
        f.push_back((char)(0x80 | 126));
        f.push_back((char)(n >> 8)); f.push_back((char)(n & 0xff));
    } else {
        f.push_back((char)(0x80 | 127));
        for (int i = 7; i >= 0; i--) f.push_back((char)((uint64_t)n >> (8 * i)));
    }
    f.append(4, '\0');
    f += payload;
    return f;
}

static int run_relay(std::vector<std::string> base, const std::string &input) {
    if (!seed_db(base)) return 2;
    signal(SIGPIPE, SIG_IGN);  // the relay may drop the connection while we still write

    // A free loopback port for this run.
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof(a);
    if (ls < 0 || bind(ls, (sockaddr *)&a, sizeof(a)) != 0 || getsockname(ls, (sockaddr *)&a, &al) != 0) { perror("port"); return 2; }
    int port = ntohs(a.sin_port);
    close(ls);

    std::vector<std::string> args = base;
    // One thread per relay stage keeps each run light and its scheduling deterministic.
    for (std::string kv : {std::string("relay.bind=127.0.0.1"), "relay.port=" + std::to_string(port), std::string("relay.nofiles=0"),
                           std::string("relay.numThreads.ingester=1"), std::string("relay.numThreads.reqWorker=1"),
                           std::string("relay.numThreads.reqMonitor=1"), std::string("relay.numThreads.negentropy=1")}) {
        args.push_back("--set");
        args.push_back(kv);
    }
    args.push_back("relay");
    std::thread([args]{ run_strfry(args); fflush(nullptr); _exit(3); }).detach();

    // Wait until the relay listens (each connect() is refused immediately until then).
    int fd = -1;
    for (int i = 0; i < 2000; i++) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(fd, (sockaddr *)&a, sizeof(a)) == 0) break;
        close(fd);
        fd = -1;
        usleep(5000);
    }
    if (fd < 0) { fprintf(stderr, "relay did not start listening\n"); return 2; }
    // If an input keeps the relay from answering the closing REQ (e.g. the subscription limit is
    // reached), stop reading after 3 s of silence instead of blocking until the fuzzer's timeout.
    timeval tv{3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::string hs = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    if (!write_all(fd, hs)) return 2;
    std::string resp;
    char buf[65536];
    while (resp.find("\r\n\r\n") == std::string::npos) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { fprintf(stderr, "no handshake reply\n"); return 2; }
        resp.append(buf, (size_t)n);
    }
    if (resp.find(" 101 ") == std::string::npos) { fprintf(stderr, "handshake refused\n"); return 2; }
    resp.erase(0, resp.find("\r\n\r\n") + 4);

    std::string frames;
    size_t start = 0;
    while (start <= input.size()) {
        size_t nl = input.find('\n', start);
        if (nl == std::string::npos) nl = input.size();
        if (nl > start) frames += ws_frame(input.substr(start, nl - start));
        start = nl + 1;
    }
    const std::string endMarker = "\"EOSE\",\"__end\"";
    frames += ws_frame("[\"REQ\",\"__end\",{\"limit\":0}]");
    write_all(fd, frames);  // the relay may close early; then the reads below see EOF

    while (resp.find(endMarker) == std::string::npos) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        resp.append(buf, (size_t)n);
    }
    // Replies from other relay threads (negentropy, monitors) can arrive after the closing EOSE:
    // drain until 200 ms of silence so they are processed before the process exits.
    timeval drain{0, 200000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &drain, sizeof(drain));
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        resp.append(buf, (size_t)n);
    }
    fwrite(resp.data(), 1, resp.size(), stdout);
    fflush(nullptr);
    close(fd);
    cleanup();
    _exit(0);  // the relay threads never return; skip static destructors racing them
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s import|fried|scan|relay|config <file>\n", argv[0]);
        return 2;
    }
    std::string mode = argv[1], input = argv[2];

    const char *tmp = getenv("TMPDIR");
    std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/strfry-fuzz-XXXXXX";
    if (!mkdtemp(tmpl.data())) { perror("mkdtemp"); return 2; }
    g_dir = tmpl;
    atexit(cleanup);

    std::string conf = g_dir + "/strfry.conf";
    {
        FILE *f = fopen(conf.c_str(), "w");
        if (!f) { perror("fopen conf"); return 2; }
        // relay.nofiles=0: strfry otherwise setrlimit()s NOFILE to 1000000 at startup and exits
        // when the hard limit is lower (GitHub/Mayhem containers), so every input would fail.
        fprintf(f, "db = \"%s/\"\ndbParams {\n  mapsize = 268435456\n}\nrelay {\n  nofiles = 0\n}\n", g_dir.c_str());
        fclose(f);
    }
    std::vector<std::string> base = {"strfry", "--config", conf};

    if (mode == "import" || mode == "fried") {
        int fd = open(input.c_str(), O_RDONLY);
        if (fd < 0) { perror("open input"); return 2; }
        dup2(fd, 0);
        close(fd);
        base.push_back("import");
        base.push_back(mode == "fried" ? "--fried" : "--no-verify");
        return run_strfry(base);
    }

    if (mode == "scan") {
        if (!seed_db(base)) return 2;

        FILE *in = fopen(input.c_str(), "rb");
        if (!in) { perror("open input"); return 2; }
        std::string filter;
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), in)) > 0) filter.append(buf, n);
        fclose(in);
        filter = filter.substr(0, strnlen(filter.c_str(), filter.size()));  // argv cannot hold NULs
        base.push_back("scan");
        base.push_back(filter);
        return run_strfry(base);
    }

    if (mode == "relay") {
        FILE *in = fopen(input.c_str(), "rb");
        if (!in) { perror("open input"); return 2; }
        std::string data;
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), in)) > 0) data.append(buf, n);
        fclose(in);
        return run_relay(base, data);
    }

    if (mode == "config") {
        return run_strfry({"strfry", "--config", input, "--set", "db=" + g_dir + "/",
                           "--set", "dbParams.mapsize=268435456", "--set", "relay.nofiles=0", "info"});
    }

    fprintf(stderr, "unknown mode %s\n", mode.c_str());
    return 2;
}
