
#include <curl/curl.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <limits.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <nlohmann/json.hpp>

#ifdef __APPLE__
    #include <mach-o/dyld.h>
#endif

namespace fs = std::filesystem;
using Json = nlohmann::json;
using StringList = std::vector<std::string>;
using StringMap = std::map<std::string, std::string>;

struct WatchTarget {
    std::string path;
    StringList keywords;
};
using WatchList = std::vector<WatchTarget>;

struct Config {
    std::string api_key;
    std::string url = "https://googleapis.com";
    std::string api_revision = "2026-05-20";
    std::string model = "gemini-3.5-flash-lite";
    std::string backend = "gemini";
    std::string local_url = "http://127.0.0";
    std::string local_model = "local-model";
    std::string local_api_key;
    std::string system_instruction;
    long connect_timeout = 10;
    long timeout = 30;
    long max_retries = 3;
    long retry_delay_ms = 1000;
    std::string host = "127.0.0.1";
    int port = 8765;
    std::string user_id;
    std::string memory_file;
    std::string exec_dir;
    std::string exec_mode = "sandbox";
    bool auto_summarize = true;
    long max_exec_steps = 3;
    WatchList watch_files;
    StringList watch_keywords;
    long watch_interval_ms = 2000;
    bool watch_silent = true;
    std::string watch_prompt = "Analyze these incoming log/stream lines. If routine/normal with no action needed, reply ONLY with: OK. If there is an error, anomaly, or action needed, either reply with /exec <script> or give a concise alert:";
};

std::string trim(const std::string& str) {
    size_t first = str.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    size_t last = str.find_last_not_of(" \t\r\n");
    return str.substr(first, (last - first + 1));
}

std::string trimQuotes(const std::string& str) {
    std::string s = trim(str);
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

std::string toLower(const std::string& str) {
    std::string out = str;
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

StringList splitArgs(const std::string& input) {
    StringList args;
    std::string cur;
    char quote = 0;
    bool in_token = false;
    for (size_t i = 0; i < input.size(); ++i) {
        char c = input.at(i);
        if (quote != 0) {
            if (c == quote) {
                quote = 0;
            } else if (c == '\\' && quote == '"' && i + 1 < input.size()) {
                cur.push_back(input.at(++i));
            } else {
                cur.push_back(c);
            }
        } else if (c == '"' || c == '\'') {
            quote = c;
            in_token = true;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (in_token) {
                args.push_back(cur);
                cur.clear();
                in_token = false;
            }
        } else {
            cur.push_back(c);
            in_token = true;
        }
    }
    if (in_token) args.push_back(cur);
    return args;
}

fs::path getExecutableDir() {
#ifdef __APPLE__
    char path[PATH_MAX];
    uint32_t size = sizeof(path);
    if (_NSGetExecutablePath(path, &size) == 0) {
        return fs::canonical(path).parent_path();
    }
    return fs::current_path();
#else
    std::error_code ec;
    fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    return ec ? fs::current_path() : exe.parent_path();
#endif
}

long parseNonNegativeLong(const std::string& val, long fallback) {
    char* end = nullptr;
    long parsed = std::strtol(val.c_str(), &end, 10);
    if (end != val.c_str() && *end == '\0' && parsed >= 0) return parsed;
    return fallback;
}

bool parseBool(const std::string& val, bool fallback) {
    std::string low = toLower(trim(val));
    if (low == "1" || low == "true" || low == "yes" || low == "on") return true;
    if (low == "0" || low == "false" || low == "no" || low == "off") return false;
    return fallback;
}

Config loadConfig(const fs::path& filepath) {
    Config cfg;
    const char* env_user = std::getenv("USER");
    cfg.user_id = (env_user && *env_user) ? env_user : "guest";

    std::ifstream file(filepath);
    if (!file.is_open()) return cfg;

    std::string line;
    while (std::getline(file, line)) {
        size_t comment_pos = line.find_first_of("#;");
        if (comment_pos != std::string::npos) line = line.substr(0, comment_pos);

        std::string cleaned = trim(line);
        if (cleaned.empty() || cleaned.front() == '[') continue;

        size_t pos = cleaned.find('=');
        if (pos != std::string::npos) {
            std::string key = trim(cleaned.substr(0, pos));
            std::string val = trimQuotes(cleaned.substr(pos + 1));

            if (key == "api_key") cfg.api_key = val;
            else if (key == "url" && !val.empty()) cfg.url = val;
            else if (key == "api_revision" && !val.empty()) cfg.api_revision = val;
            else if (key == "model" && !val.empty()) cfg.model = val;
            else if (key == "backend" && !val.empty()) cfg.backend = toLower(val);
            else if (key == "local_url" && !val.empty()) cfg.local_url = val;
            else if (key == "local_model" && !val.empty()) cfg.local_model = val;
            else if (key == "local_api_key") cfg.local_api_key = val;
            else if (key == "system_instruction") cfg.system_instruction = val;
            else if (key == "connect_timeout" && !val.empty()) cfg.connect_timeout = parseNonNegativeLong(val, cfg.connect_timeout);
            else if (key == "timeout" && !val.empty()) cfg.timeout = parseNonNegativeLong(val, cfg.timeout);
            else if (key == "max_retries" && !val.empty()) cfg.max_retries = parseNonNegativeLong(val, cfg.max_retries);
            else if (key == "retry_delay_ms" && !val.empty()) cfg.retry_delay_ms = parseNonNegativeLong(val, cfg.retry_delay_ms);
            else if (key == "host" && !val.empty()) cfg.host = val;
            else if (key == "port" && !val.empty()) cfg.port = static_cast<int>(parseNonNegativeLong(val, cfg.port));
            else if (key == "user_id" && !val.empty()) cfg.user_id = val;
            else if (key == "memory_file" && !val.empty()) cfg.memory_file = val;
            else if (key == "exec_dir" && !val.empty()) cfg.exec_dir = val;
            else if (key == "exec_mode" && !val.empty()) cfg.exec_mode = toLower(val);
            else if (key == "auto_summarize" && !val.empty()) cfg.auto_summarize = parseBool(val, cfg.auto_summarize);
            else if (key == "max_exec_steps" && !val.empty()) cfg.max_exec_steps = parseNonNegativeLong(val, cfg.max_exec_steps);
            else if ((key == "watch_files" || key == "watch_file") && !val.empty()) {
                char delim = (val.find('|') != std::string::npos || val.find(';') != std::string::npos) ? ';' : ',';
                std::stringstream ss(val);
                std::string entry;
                while (std::getline(ss, entry, delim)) {
                    std::string cleaned_entry = trim(entry);
                    if (cleaned_entry.empty()) continue;
                    WatchTarget wt;
                    size_t pipe_pos = cleaned_entry.find('|');
                    if (pipe_pos == std::string::npos) {
                        wt.path = trimQuotes(cleaned_entry);
                    } else {
                        wt.path = trimQuotes(cleaned_entry.substr(0, pipe_pos));
                        std::stringstream kss(cleaned_entry.substr(pipe_pos + 1));
                        std::string kw;
                        while (std::getline(kss, kw, ',')) {
                            std::string low_kw = toLower(trimQuotes(kw));
                            if (!low_kw.empty()) wt.keywords.push_back(low_kw);
                        }
                    }
                    if (!wt.path.empty()) cfg.watch_files.push_back(wt);
                }
            }
            else if (key == "watch_keywords" && !val.empty()) {
                std::stringstream ss(val);
                std::string item;
                while (std::getline(ss, item, ',')) {
                    std::string kw = toLower(trimQuotes(item));
                    if (!kw.empty()) cfg.watch_keywords.push_back(kw);
                }
            }
            else if (key == "watch_interval_ms" && !val.empty()) cfg.watch_interval_ms = parseNonNegativeLong(val, cfg.watch_interval_ms);
            else if (key == "watch_silent" && !val.empty()) cfg.watch_silent = parseBool(val, cfg.watch_silent);
            else if (key == "watch_prompt" && !val.empty()) cfg.watch_prompt = val;
        }
    }
    return cfg;
}

fs::path resolveMemoryPath(const Config& cfg) {
    if (!cfg.memory_file.empty()) return fs::path(cfg.memory_file);
    fs::path exe_mem = getExecutableDir() / "memory.txt";
    if (fs::exists(exe_mem)) return exe_mem;
    if (fs::exists("/etc/gemibot")) return fs::path("/etc/gemibot/memory.txt");
    return exe_mem;
}

std::string loadPersistentMemory(const fs::path& mem_path) {
    std::ifstream file(mem_path);
    if (!file.is_open()) return "";
    std::ostringstream ss;
    ss << file.rdbuf();
    return trim(ss.str());
}

bool appendPersistentMemory(const fs::path& mem_path, const std::string& note, bool add_bullet = true) {
    std::error_code ec;
    if (mem_path.has_parent_path()) fs::create_directories(mem_path.parent_path(), ec);
    if (fs::exists(mem_path, ec)) {
        fs::copy_file(mem_path, mem_path.string() + ".bak", fs::copy_options::overwrite_existing, ec);
    }
    std::ofstream file(mem_path, std::ios::app);
    if (!file.is_open()) {
        std::cerr << "[Memory Write Error] Cannot open " << mem_path << ": " << std::strerror(errno) << "\n";
        return false;
    }
    if (add_bullet) file << "- " << note << "\n";
    else file << note << "\n";
    file.flush();
    return file.good();
}

bool isPathInsideDir(const fs::path& base_dir, const fs::path& target_path) {
    auto base_it = base_dir.begin();
    auto target_it = target_path.begin();
    for (; base_it != base_dir.end(); ++base_it, ++target_it) {
        if (target_it == target_path.end() || *base_it != *target_it) return false;
    }
    return target_it != target_path.end();
}

bool runSandboxedScript(const Config& cfg,
                        const std::string& raw_cmd_line,
                        std::string& out_output,
                        std::string& out_error) {
    out_output.clear();
    out_error.clear();

    StringList tokens = splitArgs(raw_cmd_line);
    if (tokens.empty()) {
        out_error = "Usage: /exec <program_or_script> [args...]";
        return false;
    }

    std::string base_cmd = toLower(fs::path(tokens.front()).filename().string());
    if (base_cmd == "rm" || base_cmd == "rmdir" || base_cmd == "shred" ||
        base_cmd == "truncate" || base_cmd == "dd" || base_cmd == "mkfs") {
        out_error = "Blocked destructive command: " + base_cmd;
        return false;
    }
    for (const auto& t : tokens) {
        if (toLower(t).find("memory.txt") != std::string::npos) {
            out_error = "Access denied: commands cannot target memory.txt";
            return false;
        }
    }

    std::string prog_name = tokens.front();
    std::string prog_to_exec;
    fs::path work_dir;

    if (cfg.exec_mode == "system") {
        prog_to_exec = prog_name;
        if (!cfg.exec_dir.empty() && fs::exists(cfg.exec_dir)) {
            work_dir = fs::path(cfg.exec_dir);
        }
    } else {
        if (cfg.exec_dir.empty()) {
            out_error = "/exec is disabled (set 'exec_dir' or 'exec_mode = system' in config.ini)";
            return false;
        }
        if (prog_name.front() == '/' || prog_name.find("..") != std::string::npos ||
            prog_name.find_first_of("\\;&|`$><*?~") != std::string::npos) {
            out_error = "Invalid script path (sandbox mode requires relative path inside exec_dir without ..)";
            return false;
        }
        std::error_code ec;
        fs::path base_dir = fs::weakly_canonical(fs::path(cfg.exec_dir), ec);
        if (ec || !fs::exists(base_dir) || !fs::is_directory(base_dir)) {
            out_error = "Configured exec_dir does not exist: " + cfg.exec_dir;
            return false;
        }
        fs::path script_path = fs::weakly_canonical(base_dir / prog_name, ec);
        if (ec || !isPathInsideDir(base_dir, script_path)) {
            out_error = "Access denied: script escapes exec_dir";
            return false;
        }
        if (!fs::exists(script_path) || !fs::is_regular_file(script_path)) {
            out_error = "Script not found in exec_dir: " + prog_name;
            return false;
        }
        if (access(script_path.c_str(), X_OK) != 0) {
            out_error = "Script is not executable (chmod +x): " + prog_name;
            return false;
        }
        prog_to_exec = script_path.string();
        work_dir = base_dir;
    }

    std::array<int, 2> pfd{};
    if (pipe(pfd.data()) < 0) {
        out_error = "Failed to create pipe for execution";
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd.at(0));
        close(pfd.at(1));
        out_error = "Failed to fork process";
        return false;
    }

    if (pid == 0) {
        close(pfd.at(0));
        dup2(pfd.at(1), STDOUT_FILENO);
        dup2(pfd.at(1), STDERR_FILENO);
        close(pfd.at(1));

        if (!work_dir.empty()) {
if (chdir(work_dir.c_str()) != 0) _exit(127);
}
std::vector<char*> argv_exec;
argv_exec.push_back(const_cast<char*>(prog_to_exec.c_str()));
for (size_t i = 1; i < tokens.size(); ++i) {
argv_exec.push_back(const_cast<char*>(tokens.at(i).c_str()));
}
argv_exec.push_back(nullptr);
if (cfg.exec_mode == "system") {
execvp(prog_to_exec.c_str(), argv_exec.data());
} else {
execv(prog_to_exec.c_str(), argv_exec.data());
}
_exit(127);
}
close(pfd.at(1));
std::array<char, 1024> buf{};
ssize_t n = 0;
while ((n = read(pfd.at(0), buf.data(), buf.size())) > 0) {
out_output.append(buf.data(), static_cast<size_t>(n));
if (out_output.size() > 65536) {
out_output += "\n[Output truncated at 64KB]";
break;
}
}
close(pfd.at(0));
int status = 0;
waitpid(pid, &status, 0);
if (WIFEXITED(status)) {
int code = WEXITSTATUS(status);
if (code == 127 && out_output.empty()) {
out_error = "Executable not found or failed to launch: " + prog_to_exec;
return false;
}
if (code != 0) {
out_output += "\n[Exit code: " + std::to_string(code) + "]";
}
}
if (out_output.empty()) out_output = "[Command completed with no output]";
return true;
}
size_t writeCallback(void* contents, size_t size, size_t nmemb, std::string* userp) {
size_t total = size * nmemb;
userp->append(static_cast<char*>(contents), total);
return total;
}
size_t headerCallback(char* buffer, size_t size, size_t nitems, long* retry_after_sec) {
size_t total = size * nitems;
std::string line(buffer, total);
std::string lower = toLower(line);
const std::string prefix = "retry-after:";
if (lower.rfind(prefix, 0) == 0) {
std::string val = trim(line.substr(prefix.size()));
char* end = nullptr;
long sec = std::strtol(val.c_str(), &end, 10);
if (end != val.c_str() && *end == '\0' && sec > 0) *retry_after_sec = sec;
}
return total;
}
bool isRetryableCurlError(CURLcode code) {
switch (code) {
case CURLE_COULDNT_RESOLVE_HOST:
case CURLE_COULDNT_CONNECT:
case CURLE_OPERATION_TIMEDOUT:
case CURLE_GOT_NOTHING:
case CURLE_SEND_ERROR:
case CURLE_RECV_ERROR:
case CURLE_PARTIAL_FILE:
return true;
default:
return false;
}
}
bool isRetryableHttpStatus(long status) {
return status == 408 || status == 429 || status == 500 ||
status == 502 || status == 503 || status == 504;
}
static std::mutex g_local_hist_mtx;
static std::map<std::string, Json> g_local_histories;

bool queryLlamaServer(CURL* curl,
                      const Config& cfg,
                      const std::string& prompt,
                      const std::string& persistent_memory,
                      std::string& interaction_id,
                      std::string& out_reply,
                      std::string& out_error) {
    out_reply.clear();
    out_error.clear();
    curl_easy_reset(curl);

    if (interaction_id.empty()) {
        static std::atomic<long> local_seq{0};
        interaction_id = "local_" + std::to_string(++local_seq);
    }

    Json messages = Json::array();
    std::string sys_text = cfg.system_instruction;
    if (!persistent_memory.empty()) {
        if (!sys_text.empty()) sys_text += "\n\n";
        sys_text += "Persistent reference memory:\n" + persistent_memory;
    }
    if (!sys_text.empty()) {
        messages.push_back({{"role", "system"}, {"content", sys_text}});
    }

    {
        std::unique_lock lock(g_local_hist_mtx);
        auto& hist = g_local_histories[interaction_id];
        if (!hist.is_array()) hist = Json::array();
        hist.push_back({{"role", "user"}, {"content", prompt}});
        while (hist.size() > 24) {
            hist.erase(hist.begin());
        }
        for (const auto& m : hist) messages.push_back(m);
    }

    Json request_body = {
        {"model", cfg.local_model},
        {"messages", messages},
        {"stream", false}
    };

    std::string json_payload = request_body.dump(-1, ' ', false, Json::error_handler_t::replace);
    std::string response_buffer;
    long http_code = 0;

    struct curl_slist* local_headers = nullptr;
    local_headers = curl_slist_append(local_headers, "Content-Type: application/json");
    std::string bearer;
    if (!cfg.local_api_key.empty()) {
        bearer = "Authorization: Bearer " + cfg.local_api_key;
        local_headers = curl_slist_append(local_headers, bearer.c_str());
    }

    curl_easy_setopt(curl, CURLOPT_URL, cfg.local_url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, local_headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_payload.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_buffer);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, cfg.connect_timeout);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, cfg.timeout);

    CURLcode res = curl_easy_perform(curl);
    if (res == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_slist_free_all(local_headers);

    if (res != CURLE_OK) {
        out_error = "llama-server network error (" + cfg.local_url + "): " + curl_easy_strerror(res);
        return false;
    }

    Json parsed = Json::parse(response_buffer, nullptr, false);
    if (parsed.is_discarded()) {
        out_error = "llama-server JSON parse error (HTTP " + std::to_string(http_code) + ")";
        return false;
    }
    if (parsed.contains("error")) {
        out_error = "llama-server API error (HTTP " + std::to_string(http_code) + "): " +
                    parsed["error"].value("message", "Unknown error");
        return false;
    }
    if (parsed.contains("choices") && parsed["choices"].is_array() && !parsed["choices"].empty()) {
        const auto& choice = parsed["choices"].at(0);
        if (choice.contains("message") && choice["message"].contains("content")) {
            out_reply = choice["message"].value("content", "");
            std::unique_lock lock(g_local_hist_mtx);
            g_local_histories[interaction_id].push_back({{"role", "assistant"}, {"content", out_reply}});
            return true;
        }
    }

    out_error = "Unexpected llama-server response format (HTTP " + std::to_string(http_code) + ")";
    return false;
}

bool queryGemini(CURL* curl,
struct curl_slist* headers,
const Config& cfg,
const std::string& prompt,
const std::string& persistent_memory,
std::string& interaction_id,
std::string& out_reply,
std::string& out_error) {
out_reply.clear();
out_error.clear();
    curl_easy_reset(curl);
    if ((cfg.backend == "local" || cfg.backend == "offline" || cfg.backend == "llama") && !interaction_id.empty() && interaction_id.rfind("local_", 0) != 0) interaction_id.clear();
    if (cfg.backend == "gemini" && interaction_id.rfind("local_", 0) == 0) interaction_id.clear();
    if (cfg.backend == "local" || cfg.backend == "offline" || cfg.backend == "llama") {
        return queryLlamaServer(curl, cfg, prompt, persistent_memory, interaction_id, out_reply, out_error);
    }
std::string effective_input = prompt;
if (interaction_id.empty() && !persistent_memory.empty()) {
effective_input = "Persistent reference memory from previous sessions:\n" +
persistent_memory + "\n\n---\n" + prompt;
}
Json request_body = {
{"model", cfg.model},
{"input", effective_input}
};
if (!cfg.system_instruction.empty() && interaction_id.empty()) {
request_body["system_instruction"] = cfg.system_instruction;
}
if (!interaction_id.empty()) {
request_body["previous_interaction_id"] = interaction_id;
}
std::string json_payload = request_body.dump(-1, ' ', false, Json::error_handler_t::replace);
std::string response_buffer;
long http_code = 0;
long retry_after_sec = 0;
curl_easy_setopt(curl, CURLOPT_URL, cfg.url.c_str());
curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_payload.c_str());
curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeCallback);
curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_buffer);
curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, headerCallback);
curl_easy_setopt(curl, CURLOPT_HEADERDATA, &retry_after_sec);
curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, cfg.connect_timeout);
curl_easy_setopt(curl, CURLOPT_TIMEOUT, cfg.timeout);
std::mt19937 rng(unsigned(
std::chrono::steady_clock::now().time_since_epoch().count()));
std::uniform_int_distribution jitter_dist(0, 250);
CURLcode res = CURLE_OK;
long attempt = 0;
while (true) {
response_buffer.clear();
http_code = 0;
retry_after_sec = 0;
res = curl_easy_perform(curl);
if (res == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
bool transient_curl = (res != CURLE_OK) && isRetryableCurlError(res);
bool transient_http = (res == CURLE_OK) && isRetryableHttpStatus(http_code);
if ((!transient_curl && !transient_http) || attempt >= cfg.max_retries) break;
++attempt;
long wait_ms = (retry_after_sec > 0)
? (retry_after_sec * 1000L)
: (std::min(cfg.retry_delay_ms * (1L << (attempt - 1)), 30000L) + jitter_dist(rng));
std::cerr << "Warning: Retry " << attempt << "/" << cfg.max_retries
<< " in " << wait_ms << "ms...\n";
std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
}
if (res != CURLE_OK) {
out_error = (res == CURLE_OPERATION_TIMEDOUT)
? ("Request timed out after " + std::to_string(cfg.timeout) + "s")
: (std::string("Network error: ") + curl_easy_strerror(res));
return false;
}
Json parsed = Json::parse(response_buffer, nullptr, false);
if (parsed.is_discarded()) {
out_error = "JSON Parse Error (HTTP " + std::to_string(http_code) + ")";
return false;
}
if (parsed.contains("error")) {
out_error = "API Error (HTTP " + std::to_string(http_code) + "): " +
parsed["error"].value("message", "Unknown API error");
return false;
}
    if (parsed.contains("outputs") && parsed["outputs"].is_array() && !parsed["outputs"].empty()) {
        std::string next_id = parsed.value("id", interaction_id);
        for (const auto& block : parsed["outputs"]) {
            if (block.value("type", "") == "text" && block.contains("text") && block["text"].is_string()) {
                out_reply += block.value("text", "");
            } else if (block.contains("content") && block["content"].is_array()) {
                for (const auto& sub : block["content"]) {
                    if (sub.value("type", "") == "text" && sub.contains("text") && sub["text"].is_string()) {
                        out_reply += sub.value("text", "");
                    }
                }
            }
        }
        if (!out_reply.empty()) {
            interaction_id = next_id;
            return true;
        }
        if (parsed.value("status", "") == "requires_action") {
            out_error = "Gemini interaction entered 'requires_action' without text output (thread reset; please retry your question)";
            interaction_id.clear();
            return false;
        }
    }
    if (parsed.contains("steps") && parsed["steps"].is_array() && !parsed["steps"].empty()) {
        interaction_id = parsed.value("id", interaction_id);
        for (auto it = parsed["steps"].rbegin(); it != parsed["steps"].rend(); ++it) {
            if (it->contains("content") && (*it)["content"].is_array()) {
                for (const auto& block : (*it)["content"]) {
                    if (block.value("type", "") == "text" && block.contains("text")) {
                        out_reply += block.value("text", "");
                    }
                }
                if (!out_reply.empty()) return true;
            }
        }
    }
    if (parsed.value("status", "") == "requires_action") {
        interaction_id.clear();
        out_error = "Gemini returned status requires_action without text output (thread reset; try rephrasing without requesting Google Search/tools)";
        return false;
    }
out_error = "Unexpected response format (HTTP " + std::to_string(http_code) + "): " + response_buffer.substr(0, 300);
return false;
}
bool summarizeAndSaveThread(CURL* curl,
struct curl_slist* headers,
const Config& cfg,
const fs::path& mem_path,
std::string& interaction_id,
std::string& out_summary) {
out_summary.clear();
if (interaction_id.empty()) return false;
std::string sum_prompt =
"Do NOT output /exec or /remember commands. "
"Summarize the key facts, decisions, configuration details, or user preferences "
"from our conversation above into 3 to 10 concise bullet points starting with '- '. "
"Always output at least one bullet point summarizing what was discussed.";
std::string reply, err;
if (!queryGemini(curl, headers, cfg, sum_prompt, "", interaction_id, reply, err)) {
std::cerr << "[Summary API Error] " << err << "\n";
return false;
}
std::string cleaned = trim(reply);
if (cleaned.empty()) return false;
out_summary = cleaned;
return appendPersistentMemory(mem_path, cleaned, false);
}
bool extractAiCommand(const std::string& reply, const std::string& prefix, std::string& out_arg) {
std::string trimmed = trim(reply);
if (toLower(trimmed).rfind("gemibot >", 0) == 0) trimmed = trim(trimmed.substr(9));
else if (toLower(trimmed).rfind("gemibot>", 0) == 0) trimmed = trim(trimmed.substr(8));
if (toLower(trimmed).rfind(prefix, 0) == 0) {
out_arg = trim(trimmed.substr(prefix.size()));
return !out_arg.empty();
}
return false;
}
bool sendAll(int fd, const std::string& data) {
size_t sent = 0;
while (sent < data.size()) {
ssize_t n = send(fd, data.data() + sent, data.size() - sent, 0);
if (n <= 0) return false;
sent += static_cast<size_t>(n);
}
return true;
}
bool recvLine(int fd, std::string& out_line) {
out_line.clear();
char ch;
while (true) {
ssize_t n = recv(fd, &ch, 1, 0);
if (n <= 0) return !out_line.empty();
if (ch == '\n') return true;
out_line.push_back(ch);
}
}
int connectToServer(const std::string& host, int port, std::string& out_error) {
addrinfo hints{}, *res = nullptr;
hints.ai_family = AF_INET;
hints.ai_socktype = SOCK_STREAM;
std::string port_str = std::to_string(port);
if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
out_error = "Could not resolve server host: " + host;
return -1;
}
int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
if (sock < 0) {
freeaddrinfo(res);
out_error = "Failed to create client socket";
return -1;
}
if (connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
close(sock);
freeaddrinfo(res);
out_error = "Could not connect to server at " + host + ":" + port_str;
return -1;
}
freeaddrinfo(res);
return sock;
}

struct ActiveJob {
    pid_t pid;
    std::string user_id;
    std::string cmd;
};
using JobList = std::vector<ActiveJob>;

struct ClientSession {
    int fd;
    std::string user_id;
    std::string ip;
};

using ClientList = std::vector<ClientSession>;

int runServer(CURL* curl, struct curl_slist* headers, const Config& cfg) {
    (void)curl;
    signal(SIGPIPE, SIG_IGN);

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        std::cerr << "Error: Failed to create socket\n";
        return 1;
    }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(cfg.port));
    if (inet_pton(AF_INET, cfg.host.c_str(), &addr.sin_addr) <= 0) {
        std::cerr << "Error: Invalid bind IP address: " << cfg.host << "\n";
        close(server_fd);
        return 1;
    }

    if (bind(server_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << "Error: Failed to bind to " << cfg.host << ":" << cfg.port << "\n";
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, 16) < 0) {
        std::cerr << "Error: Failed to listen on socket\n";
        close(server_fd);
        return 1;
    }

    fs::path mem_path = resolveMemoryPath(cfg);
    std::string persistent_memory = loadPersistentMemory(mem_path);

    std::mutex state_mtx;
    std::mutex io_mtx;
    ClientList clients;
    std::string global_interaction_id;
    StringMap private_interactions;
    std::map<std::string, StringList> stream_keywords;
    for (const auto& wt : cfg.watch_files) {
        stream_keywords[wt.path] = wt.keywords.empty() ? cfg.watch_keywords : wt.keywords;
    }

    auto sendToFd = [&](int fd, const Json& msg) {
        sendAll(fd, msg.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
    };

    std::mutex jobs_mtx;
    JobList active_jobs;

    auto launchAsyncExec = [&](int target_fd, const std::string& owner_user, const std::string& script_cmd) {
        std::thread([&, target_fd, owner_user, script_cmd]() {
            StringList tokens = splitArgs(script_cmd);
            if (tokens.empty()) {
                sendToFd(target_fd, {{"type", "error"}, {"text", "Usage: /exec <program_or_script> [args...]"}});
                return;
            }

            std::string base_cmd = toLower(fs::path(tokens.front()).filename().string());
            if (base_cmd == "rm" || base_cmd == "rmdir" || base_cmd == "shred" ||
                base_cmd == "truncate" || base_cmd == "dd" || base_cmd == "mkfs") {
                sendToFd(target_fd, {{"type", "error"}, {"text", "Blocked destructive command: " + base_cmd}});
                return;
            }
            for (const auto& t : tokens) {
                if (toLower(t).find("memory.txt") != std::string::npos) {
                    sendToFd(target_fd, {{"type", "error"}, {"text", "Access denied: commands cannot target memory.txt"}});
                    return;
                }
            }

            std::string prog_name = tokens.front();
            std::string prog_to_exec;
            fs::path work_dir;

            if (cfg.exec_mode == "system") {
                prog_to_exec = prog_name;
                if (!cfg.exec_dir.empty() && fs::exists(cfg.exec_dir)) work_dir = fs::path(cfg.exec_dir);
            } else {
                if (cfg.exec_dir.empty()) {
                    sendToFd(target_fd, {{"type", "error"}, {"text", "/exec is disabled (set 'exec_dir' or 'exec_mode = system' in config.ini)"}});
                    return;
                }
                if (prog_name.front() == '/' || prog_name.find("..") != std::string::npos ||
                    prog_name.find_first_of("\\;&|`$><*?~") != std::string::npos) {
                    sendToFd(target_fd, {{"type", "error"}, {"text", "Invalid script path (sandbox mode requires relative path inside exec_dir without ..)"}});
                    return;
                }
                std::error_code ec;
                fs::path base_dir = fs::weakly_canonical(fs::path(cfg.exec_dir), ec);
                if (ec || !fs::exists(base_dir) || !fs::is_directory(base_dir)) {
                    sendToFd(target_fd, {{"type", "error"}, {"text", "Configured exec_dir does not exist: " + cfg.exec_dir}});
                    return;
                }
                fs::path script_path = fs::weakly_canonical(base_dir / prog_name, ec);
                if (ec || !isPathInsideDir(base_dir, script_path)) {
                    sendToFd(target_fd, {{"type", "error"}, {"text", "Access denied: script escapes exec_dir"}});
                    return;
                }
                if (!fs::exists(script_path) || !fs::is_regular_file(script_path)) {
                    sendToFd(target_fd, {{"type", "error"}, {"text", "Script not found in exec_dir: " + prog_name}});
                    return;
                }
                if (access(script_path.c_str(), X_OK) != 0) {
                    sendToFd(target_fd, {{"type", "error"}, {"text", "Script is not executable (chmod +x): " + prog_name}});
                    return;
                }
                prog_to_exec = script_path.string();
                work_dir = base_dir;
            }

            std::array<int, 2> pfd{};
            if (pipe(pfd.data()) < 0) {
                sendToFd(target_fd, {{"type", "error"}, {"text", "Failed to create pipe for execution"}});
                return;
            }

            pid_t pid = fork();
            if (pid < 0) {
                close(pfd.at(0));
                close(pfd.at(1));
                sendToFd(target_fd, {{"type", "error"}, {"text", "Failed to fork process"}});
                return;
            }

            if (pid == 0) {
                setpgid(0, 0); // Own process group so /stop kills child processes too
                close(pfd.at(0));
                dup2(pfd.at(1), STDOUT_FILENO);
                dup2(pfd.at(1), STDERR_FILENO);
                close(pfd.at(1));

                if (!work_dir.empty()) {
                    if (chdir(work_dir.c_str()) != 0) _exit(127);
                }

                std::vector<char*> argv_exec;
                argv_exec.push_back(const_cast<char*>(prog_to_exec.c_str()));
                for (size_t i = 1; i < tokens.size(); ++i) {
                    argv_exec.push_back(const_cast<char*>(tokens.at(i).c_str()));
                }
                argv_exec.push_back(nullptr);

                if (cfg.exec_mode == "system") execvp(prog_to_exec.c_str(), argv_exec.data());
                else execv(prog_to_exec.c_str(), argv_exec.data());
                _exit(127);
            }

            close(pfd.at(1));
            {
                std::unique_lock jlock(jobs_mtx);
                active_jobs.push_back({pid, owner_user, script_cmd});
            }

            sendToFd(target_fd, {{"type", "system"}, {"text", "[Started /exec " + script_cmd + " (PID " + std::to_string(pid) + ") — chat remains active; use /stop to terminate]"}});

            std::array<char, 1024> buf{};
            ssize_t n = 0;
            bool got_output = false;
            while ((n = read(pfd.at(0), buf.data(), buf.size())) > 0) {
                got_output = true;
                std::string chunk(buf.data(), static_cast<size_t>(n));
                {
                    std::unique_lock io_lock(io_mtx);
                    std::cout << "[Exec PID " << pid << "] " << chunk;
                    std::cout.flush();
                }
                sendToFd(target_fd, {{"type", "exec"}, {"text", "[PID " + std::to_string(pid) + "] " + trim(chunk)}});
            }
            close(pfd.at(0));

            int status = 0;
            waitpid(pid, &status, 0);
            {
                std::unique_lock jlock(jobs_mtx);
                active_jobs.erase(
                    std::remove_if(active_jobs.begin(), active_jobs.end(),
                                   [pid](const ActiveJob& j) { return j.pid == pid; }),
                    active_jobs.end());
            }

            int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            if (code == 127 && !got_output) {
                sendToFd(target_fd, {{"type", "error"}, {"text", "Executable not found or failed to launch: " + prog_to_exec}});
            } else {
                sendToFd(target_fd, {{"type", "system"}, {"text", "[/exec PID " + std::to_string(pid) + " finished (exit code: " + std::to_string(code) + ")]"}});
            }
        }).detach();
    };


    std::cout << "=== Gemibot Chat & AI Server listening on " << cfg.host << ":" << cfg.port
              << " (model: " << cfg.model << ") ===\n";
    std::cout << "Memory file: " << mem_path
              << (persistent_memory.empty() ? " (empty)\n" : (" (" + std::to_string(persistent_memory.size()) + " bytes)\n"));
    std::cout << "Exec mode: " << cfg.exec_mode << " (dir: " << (cfg.exec_dir.empty() ? "none" : cfg.exec_dir)
              << ", max auto-steps: " << cfg.max_exec_steps << ")\n";

    for (const auto& wt : cfg.watch_files) {
        std::string wf_path = wt.path;
        StringList active_keywords = wt.keywords.empty() ? cfg.watch_keywords : wt.keywords;
        std::cout << "Watching stream: " << wf_path
                  << " (interval: " << cfg.watch_interval_ms << "ms, silent: "
                  << (cfg.watch_silent ? "on" : "off")
                  << ", keywords: " << active_keywords.size() << ")\n";

        std::thread([&, headers, wf_path, active_keywords]() {
            CURL* watch_curl = curl_easy_init();
            if (!watch_curl) return;

            std::streampos last_pos = 0;
            bool initialized = false;
            long poll_ms = std::max(250L, cfg.watch_interval_ms);

            while (true) {
                std::this_thread::sleep_for(std::chrono::milliseconds(poll_ms));

                std::ifstream wf(wf_path, std::ios::binary);
                if (!wf.is_open()) {
                    initialized = false;
                    last_pos = 0;
                    continue;
                }

                wf.seekg(0, std::ios::end);
                std::streampos end_pos = wf.tellg();

                if (!initialized) {
                    last_pos = end_pos;
                    initialized = true;
                    continue;
                }

                if (end_pos < last_pos) last_pos = 0;
                if (end_pos == last_pos) continue;

                wf.seekg(last_pos);
                std::string new_data;
                new_data.resize(static_cast<size_t>(end_pos - last_pos));
                wf.read(&new_data.front(), static_cast<std::streamsize>(new_data.size()));
                last_pos = end_pos;

                std::string cleaned = trim(new_data);
                if (cleaned.empty()) continue;
                StringList active_keywords;
                {
                    std::unique_lock lock(state_mtx);
                    active_keywords = stream_keywords[wf_path];
                }
                if (!active_keywords.empty()) {
                    std::istringstream kss(cleaned);
                    std::string kline;
                    std::ostringstream matched_lines;
                    bool any_match = false;
                    while (std::getline(kss, kline)) {
                        std::string low_line = toLower(kline);
                        for (const auto& kw : active_keywords) {
                            if (low_line.find(kw) != std::string::npos) {
                                matched_lines << kline << "\n";
                                any_match = true;
                                break;
                            }
                        }
                    }
                    if (!any_match) continue;
                    cleaned = trim(matched_lines.str());
                }

                if (!active_keywords.empty()) {
                    std::istringstream kss(cleaned);
                    std::string kline;
                    std::ostringstream matched_lines;
                    bool any_match = false;
                    while (std::getline(kss, kline)) {
                        std::string low_line = toLower(kline);
                        for (const auto& kw : active_keywords) {
                            if (low_line.find(kw) != std::string::npos) {
                                matched_lines << kline << "\n";
                                any_match = true;
                                break;
                            }
                        }
                    }
                    if (!any_match) continue;
                    cleaned = trim(matched_lines.str());
                }
                if (cleaned.size() > 16384) cleaned = cleaned.substr(cleaned.size() - 16384);

                if (!cfg.watch_silent) {
                    std::unique_lock io_lock(io_mtx);
                    std::cout << "\n[Stream Input: " << wf_path << "]\n" << cleaned << "\n";
                }

                std::string local_id;
                std::string local_mem;
                {
                    std::unique_lock lock(state_mtx);
                    local_id = global_interaction_id;
                    local_mem = persistent_memory;
                }

                std::string current_prompt = cfg.watch_prompt +
                    (cfg.watch_silent ? "\n(If routine/normal with no action needed, reply ONLY with: OK)" : "") +
                    "\n[Source: " + wf_path + "]\n" + cleaned;

                long exec_steps = 0;
                while (true) {
                    std::string reply, err;
                    if (!queryGemini(watch_curl, headers, cfg, current_prompt, local_mem, local_id, reply, err)) {
                        std::unique_lock io_lock(io_mtx);
                        std::cerr << "[Stream AI Error (" << wf_path << ")] " << err << "\n";
                        break;
                    }

                    {
                        std::unique_lock lock(state_mtx);
                        global_interaction_id = local_id;
                    }

                    std::string trimmed_reply = trim(reply);
                    std::string low_reply = toLower(trimmed_reply);
                    if (cfg.watch_silent && (low_reply == "ok" || low_reply == "ok.")) break;

                    std::string ai_arg;
                    if (extractAiCommand(trimmed_reply, "/exec", ai_arg)) {
                        if (exec_steps >= cfg.max_exec_steps) break;
                        ++exec_steps;
                        std::string script_out, script_err;
                        if (runSandboxedScript(cfg, ai_arg, script_out, script_err)) {
                            {
                                std::unique_lock lock(state_mtx);
                                Json exec_msg = {{"type", "exec"}, {"text", "[Stream Action: /exec " + ai_arg + "]\n" + script_out}};
                                for (const auto& c : clients) sendToFd(c.fd, exec_msg);
                            }
                            current_prompt = "Output of /exec " + ai_arg + ":\n" + script_out +
                                             "\n\nIf another script is needed, reply with /exec <script>; otherwise summarize the alert concisely.";
                            continue;
                        } else {
                            std::unique_lock io_lock(io_mtx);
                            std::cerr << "[Stream Exec Error] " << script_err << "\n";
                            break;
                        }
                    }

                    {
                        std::unique_lock lock(state_mtx);
                        Json alert = {{"type", "stream"}, {"text", "[" + wf_path + "] " + trimmed_reply}};
                        for (const auto& c : clients) sendToFd(c.fd, alert);
                    }
                    {
                        std::unique_lock io_lock(io_mtx);
                        std::cout << "\nGemibot [Alert: " << wf_path << "] > " << trimmed_reply << "\n";
                    }
                    break;
                }
            }
            curl_easy_cleanup(watch_curl);
        }).detach();
    }

    std::cout << "Commands: @<user>, @all, /users, /memory, /remember <fact>, /exec <script>, /clear\n";

    while (true) {
        sockaddr_in client_addr{};
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
        if (client_fd < 0) continue;

        char ip_buf[INET_ADDRSTRLEN] = "unknown";
        inet_ntop(AF_INET, &client_addr.sin_addr, ip_buf, sizeof(ip_buf));
        std::string client_ip(ip_buf);

        std::thread([&, client_fd, client_ip]() {
            CURL* thread_curl = curl_easy_init();
            if (!thread_curl) {
                close(client_fd);
                return;
            }

            {
                std::unique_lock lock(state_mtx);
                clients.push_back({client_fd, "guest", client_ip});
            }

            std::string req_line;
            while (recvLine(client_fd, req_line)) {
                Json req = Json::parse(req_line, nullptr, false);
                if (req.is_discarded()) {
                    sendToFd(client_fd, {{"type", "error"}, {"text", "Invalid JSON request"}});
                    continue;
                }

                std::string user = req.value("user_id", "guest");
                if (user.empty()) user = "guest";
                std::string cmd = req.value("command", "");
                bool is_private = req.value("private", false);
                std::string scope_label = is_private ? "PRIVATE" : "GLOBAL";

                {
                    std::unique_lock lock(state_mtx);
                    for (auto& c : clients) {
                        if (c.fd == client_fd) {
                            c.user_id = user;
                            break;
                        }
                    }
                }

                if (cmd == "register") {
                    std::unique_lock io_lock(io_mtx);
                    std::cout << "[Connected] " << user << " @ " << client_ip << "\n";
                    continue;
                }

                if (cmd == "keywords") {
                    std::string sub = trim(req.value("text", ""));
                    std::unique_lock lock(state_mtx);
                    if (stream_keywords.empty()) {
                        sendToFd(client_fd, {{"type", "system"}, {"text", "[No watch_files configured on server]"}});
                        continue;
                    }
                    if (sub.empty()) {
                        std::ostringstream out;
                        out << "[Stream Keyword Filters]\n";
                        for (const auto& kv : stream_keywords) {
                            out << "  " << kv.first << " -> ";
                            if (kv.second.empty()) {
                                out << "(all lines / no filter)\n";
                            } else {
                                for (size_t i = 0; i < kv.second.size(); ++i) {
                                    if (i > 0) out << ", ";
                                    out << kv.second[i];
                                }
                                out << "\n";
                            }
                        }
                        sendToFd(client_fd, {{"type", "system"}, {"text", trim(out.str())}});
                        continue;
                    }
                    size_t sp1 = sub.find_first_of(" \t");
                    std::string action = toLower(sp1 == std::string::npos ? sub : sub.substr(0, sp1));
                    std::string rest = (sp1 == std::string::npos) ? "" : trim(sub.substr(sp1 + 1));
                    if (action == "clear" && !rest.empty()) {
                        std::string target = trimQuotes(rest);
                        bool matched = false;
                        for (auto& kv : stream_keywords) {
                            if (kv.first == target || fs::path(kv.first).filename().string() == target) {
                                kv.second.clear();
                                matched = true;
                                sendToFd(client_fd, {{"type", "system"}, {"text", "[Cleared keyword filter for " + kv.first + "]"}});
                            }
                        }
                        if (!matched) sendToFd(client_fd, {{"type", "error"}, {"text", "Watched file not found: " + target}});
                        continue;
                    }
                    if (action == "add" && !rest.empty()) {
                        size_t sp2 = rest.find_first_of(" \t");
                        if (sp2 == std::string::npos) {
                            sendToFd(client_fd, {{"type", "error"}, {"text", "Usage: /keywords add <file> <kw1, kw2>"}});
                            continue;
                        }
                        std::string target = trimQuotes(rest.substr(0, sp2));
                        std::string kw_csv = trim(rest.substr(sp2 + 1));
                        bool matched = false;
                        for (auto& kv : stream_keywords) {
                            if (kv.first == target || fs::path(kv.first).filename().string() == target) {
                                std::stringstream kss(kw_csv);
                                std::string item;
                                while (std::getline(kss, item, ',')) {
                                    std::string low_kw = toLower(trimQuotes(item));
                                    if (!low_kw.empty() && std::find(kv.second.begin(), kv.second.end(), low_kw) == kv.second.end()) {
                                        kv.second.push_back(low_kw);
                                    }
                                }
                                matched = true;
                                sendToFd(client_fd, {{"type", "system"}, {"text", "[Updated keywords for " + kv.first + " (" + std::to_string(kv.second.size()) + " active)]"}});
                            }
                        }
                        if (!matched) sendToFd(client_fd, {{"type", "error"}, {"text", "Watched file not found: " + target}});
                        continue;
                    }
                    sendToFd(client_fd, {{"type", "error"}, {"text", "Usage: /keywords | /keywords add <file> <kw1, kw2> | /keywords clear <file>"}});
                    continue;
                }

                if (cmd == "users") {
                    std::string list_str;
                    size_t count = 0;
                    {
                        std::unique_lock lock(state_mtx);
                        for (const auto& c : clients) {
                            if (!list_str.empty()) list_str += ", ";
                            list_str += c.user_id + " (" + c.ip + ")";
                            ++count;
                        }
                    }
                    sendToFd(client_fd, {{"type", "system"}, {"text", "[Online users (" + std::to_string(count) + "): " + list_str + "]"}});
continue;
}
if (cmd == "memory") {
std::string mem_copy;
{
std::unique_lock lock(state_mtx);
persistent_memory = loadPersistentMemory(mem_path);
mem_copy = persistent_memory;
}
std::string out = mem_copy.empty()
? ("[Memory file " + mem_path.string() + " is empty]")
: ("[Persistent Memory (" + mem_path.string() + ")]\n" + mem_copy);
sendToFd(client_fd, {{"type", "system"}, {"text", out}});
continue;
}
if (cmd == "remember") {
std::string note = trim(req.value("text", ""));
if (note.empty()) {
sendToFd(client_fd, {{"type", "error"}, {"text", "Usage: /remember "}});
continue;
}
bool saved = false;
{
std::unique_lock lock(state_mtx);
saved = appendPersistentMemory(mem_path, note);
if (saved) persistent_memory = loadPersistentMemory(mem_path);
}
if (saved) {
std::unique_lock io_lock(io_mtx);
std::cout << "[Memory saved by " << user << "]: " << note << "\n";
sendToFd(client_fd, {{"type", "system"}, {"text", "[Saved to persistent memory: " + note + "]"}});
} else {
sendToFd(client_fd, {{"type", "error"}, {"text", "Failed to write to " + mem_path.string()}});
}
continue;
}
if (cmd == "exec") {
                    std::string script_cmd = trim(req.value("text", ""));
                    {
                        std::unique_lock io_lock(io_mtx);
                        std::cout << "\n[" << user << " @ " << client_ip << " started async /exec " << script_cmd << "]\n";
                    }
                    launchAsyncExec(client_fd, user, script_cmd);
                    continue;
                }

                if (cmd == "stop") {
                    std::string pid_arg = trim(req.value("text", ""));
                    pid_t target_pid = 0;
                    std::string stopped_cmd;
                    {
                        std::unique_lock jlock(jobs_mtx);
                        if (active_jobs.empty()) {
                            sendToFd(client_fd, {{"type", "system"}, {"text", "[No active background /exec jobs running]"}});
                            continue;
                        }
                        if (!pid_arg.empty()) {
                            pid_t req_pid = static_cast<pid_t>(std::atoi(pid_arg.c_str()));
                            for (const auto& j : active_jobs) {
                                if (j.pid == req_pid) {
                                    target_pid = j.pid;
                                    stopped_cmd = j.cmd;
                                    break;
                                }
                            }
                        } else {
                            for (auto it = active_jobs.rbegin(); it != active_jobs.rend(); ++it) {
                                if (toLower(it->user_id) == toLower(user)) {
                                    target_pid = it->pid;
                                    stopped_cmd = it->cmd;
                                    break;
                                }
                            }
                            if (target_pid == 0) {
                                target_pid = active_jobs.back().pid;
                                stopped_cmd = active_jobs.back().cmd;
                            }
                        }
                    }
                    if (target_pid > 0) {
                        kill(-target_pid, SIGTERM);
                        kill(target_pid, SIGTERM);
                        sendToFd(client_fd, {{"type", "system"}, {"text", "[Sent SIGTERM to PID " + std::to_string(target_pid) + " (" + stopped_cmd + ")]"}});
                    } else {
                        sendToFd(client_fd, {{"type", "error"}, {"text", "Job PID not found: " + pid_arg}});
                    }
                    continue;
                }
if (cmd == "clear") {
std::string id_snapshot;
{
std::unique_lock lock(state_mtx);
id_snapshot = is_private ? private_interactions[toLower(user)] : global_interaction_id;
}
std::string summary;
if (!is_private && cfg.auto_summarize && !id_snapshot.empty()) {
{
std::unique_lock io_lock(io_mtx);
std::cout << "[Auto-summarizing " << scope_label << " thread into " << mem_path << "...]\n";
}
std::string temp_id = id_snapshot;
if (summarizeAndSaveThread(thread_curl, headers, cfg, mem_path, temp_id, summary)) {
std::unique_lock io_lock(io_mtx);
std::cout << "[Saved summary]\n" << summary << "\n";
}
}
{
std::unique_lock lock(state_mtx);
if (is_private) private_interactions[toLower(user)].clear();
persistent_memory = loadPersistentMemory(mem_path);
}
{
std::unique_lock io_lock(io_mtx);
std::cout << "[" << user << "@" << client_ip << " cleared " << scope_label << " memory]\n";
}
std::string notice = "[" + scope_label + " thread cleared; persistent memory reloaded]";
if (!summary.empty()) notice += "\n[Auto-saved summary to memory.txt]\n" + summary;
sendToFd(client_fd, {{"type", "system"}, {"text", notice}});
continue;
}
if (!req.contains("prompt")) {
sendToFd(client_fd, {{"type", "error"}, {"text", "Missing prompt field"}});
continue;
}
std::string raw_prompt = req.value("prompt", "");
std::string trimmed = trim(raw_prompt);
if (!trimmed.empty() && trimmed.front() == '@') {
size_t space_pos = trimmed.find_first_of(" \t");
std::string target = (space_pos == std::string::npos) ? trimmed.substr(1) : trimmed.substr(1, space_pos - 1);
std::string body = (space_pos == std::string::npos) ? "" : trim(trimmed.substr(space_pos + 1));
if (target.empty() || body.empty()) {
sendToFd(client_fd, {{"type", "error"}, {"text", "Usage: @  or @all "}});
continue;
}
std::string target_lower = toLower(target);
std::unique_lock lock(state_mtx);
if (target_lower == "all") {
{
std::unique_lock io_lock(io_mtx);
std::cout << "\n[" << user << " -> @all] " << body << "\n";
}
Json bcast = {{"type", "broadcast"}, {"from", user}, {"text", body}};
for (const auto& c : clients) sendToFd(c.fd, bcast);
} else {
int delivered = 0;
Json dm = {{"type", "dm"}, {"from", user}, {"to", target}, {"text", body}};
for (const auto& c : clients) {
if (toLower(c.user_id) == target_lower) {
sendToFd(c.fd, dm);
++delivered;
}
}
if (delivered > 0) {
{
std::unique_lock io_lock(io_mtx);
std::cout << "\n[" << user << " -> @" << target << "] " << body << "\n";
}
sendToFd(client_fd, {{"type", "dm_sent"}, {"to", target}, {"text", body}});
} else {
sendToFd(client_fd, {{"type", "error"}, {"text", "User '" + target + "' is not connected"}});
}
}
continue;
}
std::string current_prompt = is_private ? raw_prompt : ("[" + user + "]: " + raw_prompt);
{
std::unique_lock io_lock(io_mtx);
std::cout << "\n[" << user << " @ " << client_ip << " (" << scope_label << ")] > " << raw_prompt << "\n";
}
std::string local_id;
std::string local_mem;
{
std::unique_lock lock(state_mtx);
local_id = is_private ? private_interactions[toLower(user)] : global_interaction_id;
local_mem = persistent_memory;
}
long exec_steps = 0;
while (true) {
std::string reply, err;
                    Config req_cfg = cfg;
                    std::string req_backend = toLower(req.value("backend", ""));
                    if (req_backend == "local" || req_backend == "offline" || req_backend == "llama") req_cfg.backend = "local";
                    else if (req_backend == "gemini" || req_backend == "online") req_cfg.backend = "gemini";
if (!queryGemini(thread_curl, headers, req_cfg, current_prompt, local_mem, local_id, reply, err)) {
{
std::unique_lock lock(state_mtx);
if (is_private) private_interactions[toLower(user)] = local_id;
else global_interaction_id = local_id;
}
{
std::unique_lock io_lock(io_mtx);
std::cerr << "[Error] " << err << "\n";
}
sendToFd(client_fd, {{"type", "error"}, {"text", err}});
break;
}
{
std::unique_lock lock(state_mtx);
if (is_private) private_interactions[toLower(user)] = local_id;
else global_interaction_id = local_id;
}
{
std::unique_lock io_lock(io_mtx);
std::cout << "Gemibot > " << reply << "\n";
}
std::string ai_arg;
if (extractAiCommand(reply, "/remember", ai_arg)) {
bool saved = false;
{
std::unique_lock lock(state_mtx);
saved = appendPersistentMemory(mem_path, ai_arg, ai_arg.front() != '-');
if (saved) persistent_memory = loadPersistentMemory(mem_path);
}
if (saved) {
{
std::unique_lock io_lock(io_mtx);
std::cout << "[AI saved memory]: " << ai_arg << "\n";
}
sendToFd(client_fd, {{"type", "system"}, {"text", "[Gemibot saved to memory.txt]\n" + ai_arg}});
} else {
sendToFd(client_fd, {{"type", "error"}, {"text", "Failed to write to " + mem_path.string()}});
}
break;
} else if (extractAiCommand(reply, "/exec", ai_arg)) {
if (exec_steps >= cfg.max_exec_steps) {
std::string stop_msg = "[Stopped auto-exec after reaching max_exec_steps (" + std::to_string(cfg.max_exec_steps) + ")]";
{
std::unique_lock io_lock(io_mtx);
std::cerr << stop_msg << "\n";
}
sendToFd(client_fd, {{"type", "system"}, {"text", stop_msg}});
break;
}
++exec_steps;
{
std::unique_lock io_lock(io_mtx);
std::cout << "[AI auto-exec step " << exec_steps << "/" << cfg.max_exec_steps << ": /exec " << ai_arg << "]\n";
}
std::string script_out, script_err;
if (runSandboxedScript(cfg, ai_arg, script_out, script_err)) {
{
std::unique_lock io_lock(io_mtx);
std::cout << script_out << "\n";
}
sendToFd(client_fd, {{"type", "exec"}, {"text", script_out}});
current_prompt = "Output of /exec " + ai_arg + ":\n" + script_out +
"\n\nIf another script is needed, respond with /exec ; otherwise give your final answer.";
} else {
{
std::unique_lock io_lock(io_mtx);
std::cerr << "[AI Exec Error] " << script_err << "\n";
}
sendToFd(client_fd, {{"type", "error"}, {"text", script_err}});
break;
}
} else {
sendToFd(client_fd, {{"type", "gemini"}, {"text", reply}});
break;
}
}
}
{
std::unique_lock lock(state_mtx);
for (const auto& c : clients) {
if (c.fd == client_fd) {
std::unique_lock io_lock(io_mtx);
std::cout << "[Disconnected] " << c.user_id << " @ " << c.ip << "\n";
break;
}
}
clients.erase(
std::remove_if(clients.begin(), clients.end(),
[client_fd](const ClientSession& s) { return s.fd == client_fd; }),
clients.end());
}
curl_easy_cleanup(thread_curl);
close(client_fd);
}).detach();
}
close(server_fd);
return 0;
}

static termios g_orig_termios;
static std::atomic_bool g_termios_saved{false};
static std::atomic_bool g_winch_resized{false};

void handleWinch(int) {
    g_winch_resized = true;
}

void restoreTerminalState() {
    if (g_termios_saved.exchange(false)) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_orig_termios);
    }
    std::cout << "\033[r\033[?25h\033[?1049l";
    std::cout.flush();
}

void handleTuiExitSignal(int) {
    restoreTerminalState();
    _exit(0);
}

std::string getHelpText() {
    return
        "Gemibot - Gemini Interactions API CLI, Multi-User LAN Chat & Stream Monitor\n\n"
        "CLI SWITCHES:\n"
        "  gemibot \"<prompt>\"                 Send a single direct query (also reads piped stdin)\n"
        "  gemibot -i | --chat                Start local 2-window interactive chat\n"
        "  gemibot --server                   Start multi-user TCP chat, AI & stream server\n"
        "  gemibot --client                   Connect to server (2-window split chat)\n"
        "  gemibot --client \"<msg>\"           Send one-shot query, @user DM, or /command to server\n"
        "  --host <IP>                        Override server bind/target IP (default: 127.0.0.1)\n"
        "  --port <N>                         Override server TCP port (default: 8765)\n"
        "  -u, --user <ID>                    Set username for chat, @mentions & private threads\n"
        "  --private                          Start client in isolated per-user conversation thread\n"
        "  --silent                           Start client with [Stream AI] alerts muted\n"
        "  --no-tui                           Disable 2-window split screen (use plain scrolling)\n"
        "  -h, --help                         Show this reference guide\n\n"
        "INTERACTIVE COMMANDS:\n"
        "  @<user> <msg>                      Send direct message to <user> only (bypasses AI)\n"
        "  @all <msg>                         Broadcast message to all connected users\n"
        "  /users | /who                      List currently connected users and IPs\n"
        "  /Private                           Switch to your separate per-user AI thread\n"
        "  /Global                            Switch back to the shared room AI thread\n"
        "  /silent                            Toggle muting background [Stream AI] alerts\n"
        "  /memory                            View contents of persistent memory.txt\n"
        "  /remember <fact>                   Append <fact> to memory.txt\n"
        "  /exec <script> [args]              Run script in exec_dir (or system binary if enabled)\n"
        "  /clear | /reset                    Summarize Global chat to memory.txt & reset thread\n"
        "  /help                              Show interactive command summary\n"
        "  /exit | /quit                      Exit chat (or Ctrl+D)\n\n"
        "TWO-WINDOW INPUT KEYS:\n"
        "  Enter                              Send message (all lines in the 5-line box)\n"
        "  Alt+Enter or Ctrl+J                Insert a new line inside the 5-line input box\n\n"
        "CONFIG.INI KEYS ([Gemini]):\n"
        "  api_key, model, url, api_revision, system_instruction, host, port, user_id,\n"
        "  memory_file, auto_summarize (1/0), exec_dir, exec_mode (sandbox/system),\n"
        "  max_exec_steps, watch_files (comma-separated), watch_interval_ms, watch_silent (1/0),\n"
        "  watch_prompt, connect_timeout, timeout, max_retries, retry_delay_ms\n";
}

struct ClientUiState {
    std::mutex io_mtx;
    std::atomic_bool running{true};
    bool private_mode = false;
    bool mute_streams = false;
    std::string backend_mode = "gemini";
    bool tui_enabled = true;
    std::string user_id;
    std::string host_label;

    int term_rows = 24;
    int term_cols = 80;
    int scroll_offset = 0;
    StringList history;
    StringList input_lines{""};
};

void updateTermSize(ClientUiState& st) {
    winsize ws{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row >= 10 && ws.ws_col >= 20) {
        st.term_rows = ws.ws_row;
        st.term_cols = ws.ws_col;
    } else {
        st.term_rows = 24;
        st.term_cols = 80;
    }
}

void wrapAndAppendHistory(ClientUiState& st, const std::string& block) {
    int width = std::max(20, st.term_cols - 1);
    std::istringstream iss(block);
    std::string raw_line;
    while (std::getline(iss, raw_line)) {
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.pop_back();
        if (raw_line.empty()) {
            st.history.push_back("");
            continue;
        }
        for (size_t i = 0; i < raw_line.size(); i += static_cast<size_t>(width)) {
            st.history.push_back(raw_line.substr(i, static_cast<size_t>(width)));
        }
    }
    if (st.history.size() > 1000) {
        st.history.erase(st.history.begin(), st.history.begin() + static_cast<long>(st.history.size() - 1000));
    }
}

void renderSplitScreen(ClientUiState& st, bool full_redraw = false) {
    if (!st.tui_enabled) {
        std::string tag = st.private_mode ? "Private" : "Global";
        std::cout << "[" << st.user_id << " | " << tag << "] > ";
        std::cout.flush();
        return;
    }

    updateTermSize(st);
    int top_height = std::max(3, st.term_rows - 6);
    int divider_row = top_height + 1;
    int input_start_row = top_height + 2;

    std::ostringstream out;
    out << "\033[r\033[?25l";
    if (full_redraw) out << "\033[?1049h\033[2J";

    int hist_count = static_cast<int>(st.history.size());
    int max_scroll = std::max(0, hist_count - top_height);
    if (st.scroll_offset > max_scroll) st.scroll_offset = max_scroll;
    if (st.scroll_offset < 0) st.scroll_offset = 0;
    int start_idx = std::max(0, hist_count - top_height - st.scroll_offset);
    for (int r = 0; r < top_height; ++r) {
        out << "\033[" << (r + 1) << ";1H\033[2K";
        int idx = start_idx + r;
        if (idx < hist_count) out << st.history.at(static_cast<size_t>(idx));
    }

    std::string mode_tag = st.private_mode ? "PRIVATE" : "GLOBAL";
    std::string stream_tag = st.mute_streams ? "MUTED" : "ON";
    std::string scroll_tag = (st.scroll_offset > 0) ? (" | SCROLL +" + std::to_string(st.scroll_offset)) : "";
    std::string bar = " Gemibot [" + st.user_id + " @ " + st.host_label + "] | " + mode_tag +
                      " | " + toLower(st.backend_mode) + " | Streams:" + stream_tag + scroll_tag + " | PgUp/PgDn:Scroll | /help ";
    if (static_cast<int>(bar.size()) > st.term_cols) {
        bar = bar.substr(0, static_cast<size_t>(st.term_cols));
    } else {
        bar.append(static_cast<size_t>(st.term_cols - static_cast<int>(bar.size())), '=');
    }
    out << "\033[" << divider_row << ";1H\033[7m" << bar << "\033[0m";

    int visible_input = std::min(5, static_cast<int>(st.input_lines.size()));
    int input_offset = static_cast<int>(st.input_lines.size()) - visible_input;
    std::string prefix = "[" + st.user_id + "] > ";

    int cursor_row = input_start_row;
    int cursor_col = static_cast<int>(prefix.size()) + 1;

    for (int i = 0; i < 5; ++i) {
        int row = input_start_row + i;
        out << "\033[" << row << ";1H\033[2K";
        if (i < visible_input) {
            std::string line_prefix = (input_offset + i == 0) ? prefix : "  ... > ";
            const std::string& txt = st.input_lines.at(static_cast<size_t>(input_offset + i));
            std::string combined = line_prefix + txt;
            if (static_cast<int>(combined.size()) >= st.term_cols) {
                combined = combined.substr(combined.size() - static_cast<size_t>(st.term_cols - 1));
            }
            out << combined;
            cursor_row = row;
            cursor_col = static_cast<int>(combined.size()) + 1;
        }
    }

    out << "\033[" << cursor_row << ";" << cursor_col << "H\033[?25h";
    std::cout << out.str();
    std::cout.flush();
}

void appendUiMessage(ClientUiState& st, const std::string& text) {
    if (st.tui_enabled) {
        wrapAndAppendHistory(st, text);
        renderSplitScreen(st, false);
    } else {
        std::cout << "\r\033[K" << text << "\n\n";
        renderSplitScreen(st, false);
    }
}

void clientReaderLoop(int sock, ClientUiState* st) {
    std::string resp_line;
    while (recvLine(sock, resp_line)) {
        Json msg = Json::parse(resp_line, nullptr, false);
        std::unique_lock lock(st->io_mtx);
        if (msg.is_discarded()) continue;

        std::string mtype = msg.value("type", "");
        std::string text = msg.value("text", "");

        if (mtype == "stream" && st->mute_streams) continue;

        if (mtype == "gemini") {
            appendUiMessage(*st, "Gemibot > " + text + "\n");
        } else if (mtype == "stream") {
            appendUiMessage(*st, "[Stream AI] > " + text + "\n");
        } else if (mtype == "exec") {
            appendUiMessage(*st, "[Exec Output]\n" + text + "\n");
        } else if (mtype == "dm") {
            appendUiMessage(*st, "[DM from " + msg.value("from", "unknown") + "]: " + text + "\n");
        } else if (mtype == "dm_sent") {
            appendUiMessage(*st, "[Sent DM to @" + msg.value("to", "unknown") + "]\n");
        } else if (mtype == "broadcast") {
            std::string from = msg.value("from", "unknown");
            if (toLower(from) != toLower(st->user_id)) {
                appendUiMessage(*st, "[@all from " + from + "]: " + text + "\n");
            }
        } else if (mtype == "system") {
            appendUiMessage(*st, text + "\n");
        } else if (mtype == "error") {
            appendUiMessage(*st, "Error: " + text + "\n");
        }
    }

    if (st->running.exchange(false)) {
        std::unique_lock lock(st->io_mtx);
        appendUiMessage(*st, "[Disconnected from server]");
    }
}

bool enableRawTuiMode() {
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) return false;
    if (tcgetattr(STDIN_FILENO, &g_orig_termios) != 0) return false;
    termios raw = g_orig_termios;
    raw.c_lflag &= static_cast<tcflag_t>(~(ECHO | ICANON));
    raw.c_iflag &= static_cast<tcflag_t>(~(IXON | ICRNL));
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 1;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) return false;
g_termios_saved = true;
std::atexit(restoreTerminalState);
signal(SIGINT, handleTuiExitSignal);
signal(SIGTERM, handleTuiExitSignal);
signal(SIGWINCH, handleWinch);
return true;
}
bool readTuiMessage(ClientUiState& st, std::string& out_message) {
    out_message.clear();
    while (st.running) {
        if (g_winch_resized.exchange(false)) {
            std::unique_lock lock(st.io_mtx);
            renderSplitScreen(st, true);
        }

        char ch = 0;
        ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n <= 0) continue;

        std::unique_lock lock(st.io_mtx);
        if (ch == 4) return false;

        if (ch == '\n') {
            if (st.input_lines.size() < 5) {
                st.input_lines.push_back("");
                renderSplitScreen(st, false);
            }
            continue;
        }

        if (ch == '\r') {
            std::ostringstream joined;
            for (size_t i = 0; i < st.input_lines.size(); ++i) {
                if (i > 0) joined << "\n";
                joined << st.input_lines.at(i);
            }
            out_message = joined.str();
            st.scroll_offset = 0;
            st.input_lines.clear();
            st.input_lines.push_back("");
            renderSplitScreen(st, false);
            return true;
        }

        if (ch == 127 || ch == 8) {
            if (!st.input_lines.back().empty()) {
                st.input_lines.back().pop_back();
            } else if (st.input_lines.size() > 1) {
                st.input_lines.pop_back();
            }
            renderSplitScreen(st, false);
            continue;
        }

        if (ch == 27) {
            char seq1 = 0;
            if (read(STDIN_FILENO, &seq1, 1) > 0) {
                if (seq1 == '\r' || seq1 == '\n') {
                    if (st.input_lines.size() < 5) {
                        st.input_lines.push_back("");
                        renderSplitScreen(st, false);
                    }
                } else if (seq1 == '[' || seq1 == 'O') {
                    char seq2 = 0;
                    if (read(STDIN_FILENO, &seq2, 1) > 0) {
                        int page_step = std::max(3, (st.term_rows - 6) / 2);
                        if (seq2 == 'A') {
                            st.scroll_offset += 1;
                            renderSplitScreen(st, false);
                        } else if (seq2 == 'B') {
                            st.scroll_offset = std::max(0, st.scroll_offset - 1);
                            renderSplitScreen(st, false);
                        } else if (seq2 == 'F') {
                            st.scroll_offset = 0;
                            renderSplitScreen(st, false);
                        } else if (seq2 >= '0' && seq2 <= '9') {
                            char seq3 = 0;
                            if (read(STDIN_FILENO, &seq3, 1) > 0 && seq3 == '~') {
                                if (seq2 == '5') {
                                    st.scroll_offset += page_step;
                                    renderSplitScreen(st, false);
                                } else if (seq2 == '6') {
                                    st.scroll_offset = std::max(0, st.scroll_offset - page_step);
                                    renderSplitScreen(st, false);
                                } else if (seq2 == '4' || seq2 == '8') {
                                    st.scroll_offset = 0;
                                    renderSplitScreen(st, false);
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }

        if ((unsigned char)(ch) >= 32) {
            st.input_lines.back().push_back(ch);
            renderSplitScreen(st, false);
        }
    }
    return false;
}

int main(int argc, char* argv[]) {
signal(SIGPIPE, SIG_IGN);
std::string mode = "local";
bool chat_mode = false;
bool private_mode = false;
bool silent_streams = false;
bool no_tui = false;
    bool offline_flag = false;
    bool online_flag = false;
std::string override_host;
int override_port = 0;
std::string override_user;
std::string cli_prompt;
for (int i = 1; i < argc; ++i) {
std::string arg = argv[i];
if (arg == "-h" || arg == "--help") {
std::cout << getHelpText();
return 0;
} else if (arg == "--server") mode = "server";
else if (arg == "--client" || arg == "--client-chat") {
mode = "client";
if (arg == "--client-chat") chat_mode = true;
} else if (arg == "--private") private_mode = true;
else if (arg == "--silent") silent_streams = true;
else if (arg == "--no-tui") no_tui = true;
        else if (arg == "--offline" || arg == "--local") offline_flag = true;
        else if (arg == "--online" || arg == "--gemini") online_flag = true;
else if (arg == "-i" || arg == "--chat") chat_mode = true;
else if ((arg == "-u" || arg == "--user") && i + 1 < argc) override_user = argv[++i];
else if (arg == "--host" && i + 1 < argc) override_host = argv[++i];
else if (arg == "--port" && i + 1 < argc) override_port = std::atoi(argv[++i]);
else {
if (!cli_prompt.empty()) cli_prompt += " ";
cli_prompt += arg;
}
}
std::string piped_input;
if (mode != "server" && !isatty(fileno(stdin))) {
std::ostringstream ss;
ss << std::cin.rdbuf();
piped_input = ss.str();
}
if (mode == "client" && cli_prompt.empty() && piped_input.empty()) chat_mode = true;
if (mode == "local" && !chat_mode && cli_prompt.empty() && piped_input.empty()) {
std::cout << getHelpText();
return 1;
}
fs::path config_path = getExecutableDir() / "config.ini";
if (!fs::exists(config_path)) {
config_path = fs::exists("/etc/gemibot/config.ini") ? "/etc/gemibot/config.ini" : "config.ini";
}
Config cfg = loadConfig(config_path);
if (!override_host.empty()) cfg.host = override_host;
if (override_port > 0) cfg.port = override_port;
if (!override_user.empty()) cfg.user_id = override_user;
    if (offline_flag) cfg.backend = "local";
    if (online_flag) cfg.backend = "gemini";
if (mode == "client") {
std::string conn_err;
int sock = connectToServer(cfg.host, cfg.port, conn_err);
if (sock < 0) {
std::cerr << "Error: " << conn_err << "\n";
return 1;
}
if (chat_mode) {
sendAll(sock, Json{{"command", "register"}, {"user_id", cfg.user_id}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
ClientUiState ui;
ui.private_mode = private_mode;
ui.mute_streams = silent_streams;
            ui.backend_mode = cfg.backend;
ui.user_id = cfg.user_id;
ui.host_label = cfg.host + ":" + std::to_string(cfg.port);
ui.tui_enabled = (!no_tui) && enableRawTuiMode();
std::thread reader(clientReaderLoop, sock, &ui);
{
std::unique_lock lock(ui.io_mtx);
std::string welcome =
"=== Connected to Gemibot (" + ui.host_label + ") as " + cfg.user_id + " ===\n"
"Chat: @  (DM), @all  (everyone), plain text (Gemibot AI)\n"
"Cmds: /users, /memory, /remember, /exec, /Private, /Global, /silent, /clear, /help, /exit\n";
if (ui.tui_enabled) {
wrapAndAppendHistory(ui, welcome);
renderSplitScreen(ui, true);
} else {
std::cout << welcome << "\n";
renderSplitScreen(ui, false);
}
}
std::string line;
while (ui.running) {
bool got_input = ui.tui_enabled
? readTuiMessage(ui, line)
: bool(std::getline(std::cin, line));
if (!got_input) break;
std::string trimmed_line = trim(line);
std::string lower_cmd = toLower(trimmed_line);
if (trimmed_line.empty()) {
std::unique_lock lock(ui.io_mtx);
renderSplitScreen(ui, false);
continue;
}
if (lower_cmd == "/exit" || lower_cmd == "/quit") break;
            if (lower_cmd == "/offline" || lower_cmd == "/local") {
                ui.backend_mode = "local";
                appendUiMessage(ui, "[Switched to OFFLINE llama-server on server]\n");
                continue;
            }
            if (lower_cmd == "/online" || lower_cmd == "/gemini") {
                ui.backend_mode = "gemini";
                appendUiMessage(ui, "[Switched to ONLINE Gemini on server]\n");
                continue;
            }
if (lower_cmd == "/help") {
std::unique_lock lock(ui.io_mtx);
appendUiMessage(ui, getHelpText());
continue;
}
                if (lower_cmd == "/keywords" || lower_cmd.rfind("/keywords ", 0) == 0) {
                    std::string arg = (trimmed_line.size() > 9) ? trim(trimmed_line.substr(9)) : "";
                    sendAll(sock, Json{{"command", "keywords"}, {"user_id", cfg.user_id}, {"text", arg}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
                    continue;
                }
if (lower_cmd == "/users" || lower_cmd == "/who") {
sendAll(sock, Json{{"command", "users"}, {"user_id", cfg.user_id}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
continue;
}
if (lower_cmd == "/memory") {
sendAll(sock, Json{{"command", "memory"}, {"user_id", cfg.user_id}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
continue;
}
if (lower_cmd.rfind("/remember", 0) == 0) {
sendAll(sock, Json{{"command", "remember"}, {"user_id", cfg.user_id}, {"text", trim(trimmed_line.substr(9))}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
continue;
}
if (lower_cmd == "/stop" || lower_cmd.rfind("/stop ", 0) == 0) {
                    std::string arg = (trimmed_line.size() > 5) ? trim(trimmed_line.substr(5)) : "";
                    sendAll(sock, Json{{"command", "stop"}, {"user_id", cfg.user_id}, {"text", arg}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
                    continue;
                }
                if (lower_cmd.rfind("/exec", 0) == 0) {
sendAll(sock, Json{{"command", "exec"}, {"user_id", cfg.user_id}, {"text", trim(trimmed_line.substr(5))}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
continue;
}
if (lower_cmd == "/silent") {
std::unique_lock lock(ui.io_mtx);
ui.mute_streams = !ui.mute_streams;
appendUiMessage(ui, ui.mute_streams ? "[Stream alerts MUTED on this client]\n" : "[Stream alerts UNMUTED on this client]\n");
continue;
}
if (lower_cmd == "/private") {
std::unique_lock lock(ui.io_mtx);
ui.private_mode = true;
appendUiMessage(ui, "[Switched to PRIVATE thread for user '" + cfg.user_id + "']\n");
continue;
}
if (lower_cmd == "/global") {
std::unique_lock lock(ui.io_mtx);
ui.private_mode = false;
appendUiMessage(ui, "[Switched to GLOBAL shared thread]\n");
continue;
}
if (lower_cmd == "/clear" || lower_cmd == "/reset") {
if (ui.tui_enabled) {
std::unique_lock lock(ui.io_mtx);
ui.history.clear();
}
sendAll(sock, Json{{"command", "clear"}, {"user_id", cfg.user_id}, {"private", ui.private_mode}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n");
continue;
}
{
std::unique_lock lock(ui.io_mtx);
if (ui.tui_enabled) {
appendUiMessage(ui, "[" + cfg.user_id + "] > " + line + "\n");
}
}
if (!sendAll(sock, Json{{"prompt", line}, {"user_id", cfg.user_id}, {"private", ui.private_mode}, {"backend", ui.backend_mode}}.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n")) break;
}
ui.running = false;
shutdown(sock, SHUT_RDWR);
close(sock);
if (reader.joinable()) reader.join();
if (ui.tui_enabled) restoreTerminalState();
return 0;
}
std::string final_prompt = (!cli_prompt.empty() && !piped_input.empty())
? (cli_prompt + "\n\n---\n" + piped_input)
: (!cli_prompt.empty() ? cli_prompt : piped_input);
std::string trimmed_prompt = trim(final_prompt);
std::string lower_cmd = toLower(trimmed_prompt);
Json req;
if (lower_cmd == "/keywords" || lower_cmd.rfind("/keywords ", 0) == 0) req = {{"command", "keywords"}, {"user_id", cfg.user_id}, {"text", (trimmed_prompt.size() > 9) ? trim(trimmed_prompt.substr(9)) : ""}};
        else if (lower_cmd == "/users" || lower_cmd == "/who") req = {{"command", "users"}, {"user_id", cfg.user_id}};
else if (lower_cmd == "/memory") req = {{"command", "memory"}, {"user_id", cfg.user_id}};
else if (lower_cmd.rfind("/remember", 0) == 0) req = {{"command", "remember"}, {"user_id", cfg.user_id}, {"text", trim(trimmed_prompt.substr(9))}};
else if (lower_cmd == "/stop" || lower_cmd.rfind("/stop ", 0) == 0) req = {{"command", "stop"}, {"user_id", cfg.user_id}, {"text", (trimmed_prompt.size() > 5) ? trim(trimmed_prompt.substr(5)) : ""}};
        else if (lower_cmd.rfind("/exec", 0) == 0) req = {{"command", "exec"}, {"user_id", cfg.user_id}, {"text", trim(trimmed_prompt.substr(5))}};
else if (lower_cmd == "/clear" || lower_cmd == "/reset") req = {{"command", "clear"}, {"user_id", cfg.user_id}, {"private", private_mode}};
else req = {{"prompt", final_prompt}, {"user_id", cfg.user_id}, {"private", private_mode}, {"backend", cfg.backend}};
if (!sendAll(sock, req.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n")) {
close(sock);
std::cerr << "Error: Failed to send request to server\n";
return 1;
}
std::string resp_line;
bool got = recvLine(sock, resp_line);
close(sock);
if (!got) {
std::cerr << "Error: Empty response from server\n";
return 1;
}
Json msg = Json::parse(resp_line, nullptr, false);
if (msg.is_discarded()) {
std::cerr << "Error: Invalid JSON response from server\n";
return 1;
}
std::string text = msg.value("text", "");
if (msg.value("type", "") == "error") {
std::cerr << "Error: " << text << "\n";
return 1;
}
std::cout << text << "\n";
return 0;
}
if (cfg.backend != "local" && cfg.backend != "offline" && cfg.backend != "llama" && (cfg.api_key.empty() || cfg.api_key == "YOUR_ACTUAL_API_KEY_HERE")) {
std::cerr << "Error: Valid 'api_key' not found in " << config_path << "\n";
return 1;
}
CURL* curl = curl_easy_init();
if (!curl) return 1;
std::string auth_header = "x-goog-api-key: " + cfg.api_key;
std::string revision_header = "Api-Revision: " + cfg.api_revision;
struct curl_slist* headers = nullptr;
headers = curl_slist_append(headers, "Content-Type: application/json");
headers = curl_slist_append(headers, auth_header.c_str());
headers = curl_slist_append(headers, revision_header.c_str());
fs::path mem_path = resolveMemoryPath(cfg);
std::string persistent_memory = loadPersistentMemory(mem_path);
int exit_code = 0;
if (mode == "server") {
exit_code = runServer(curl, headers, cfg);
} else if (chat_mode) {
std::string interaction_id;
ClientUiState ui;
ui.user_id = cfg.user_id;
ui.host_label = cfg.model;
        ui.backend_mode = cfg.backend;
ui.tui_enabled = (!no_tui) && enableRawTuiMode();
std::string welcome = "=== Gemibot Local Chat (" + cfg.model + ") ===\n"
"Cmds: /memory, /remember, /exec, /clear, /help, /exit\n";
if (ui.tui_enabled) {
wrapAndAppendHistory(ui, welcome);
renderSplitScreen(ui, true);
} else {
std::cout << welcome << "\n";
renderSplitScreen(ui, false);
}
std::string line;
bool first_arg = !cli_prompt.empty();
while (ui.running) {
if (first_arg) {
line = cli_prompt;
first_arg = false;
} else {
bool got_input = ui.tui_enabled
? readTuiMessage(ui, line)
: bool(std::getline(std::cin, line));
if (!got_input) break;
}
std::string trimmed_line = trim(line);
std::string lower_cmd = toLower(trimmed_line);
if (trimmed_line.empty()) {
renderSplitScreen(ui, false);
continue;
}
if (lower_cmd == "/exit" || lower_cmd == "/quit") break;
            if (lower_cmd == "/offline" || lower_cmd == "/local") {
                cfg.backend = "local";
                ui.backend_mode = "local";
                interaction_id.clear();
                appendUiMessage(ui, "[Switched to OFFLINE llama-server (" + cfg.local_url + ")]\n");
                continue;
            }
            if (lower_cmd == "/online" || lower_cmd == "/gemini") {
                cfg.backend = "gemini";
                ui.backend_mode = "gemini";
                interaction_id.clear();
                appendUiMessage(ui, "[Switched to ONLINE Gemini (" + cfg.model + ")]\n");
                continue;
            }
if (lower_cmd == "/help") {
appendUiMessage(ui, getHelpText());
continue;
}
if (lower_cmd == "/memory") {
persistent_memory = loadPersistentMemory(mem_path);
appendUiMessage(ui, persistent_memory.empty() ? "[Memory file is empty]\n" : (persistent_memory + "\n"));
continue;
}
if (lower_cmd.rfind("/remember", 0) == 0) {
std::string note = trim(trimmed_line.substr(9));
if (!note.empty() && appendPersistentMemory(mem_path, note)) {
persistent_memory = loadPersistentMemory(mem_path);
appendUiMessage(ui, "[Saved to persistent memory: " + note + "]\n");
}
continue;
}
if (lower_cmd == "/clear" || lower_cmd == "/reset") {
std::string summary;
if (cfg.auto_summarize && !interaction_id.empty()) {
if (summarizeAndSaveThread(curl, headers, cfg, mem_path, interaction_id, summary)) {
appendUiMessage(ui, "[Auto-saved summary to memory.txt]\n" + summary + "\n");
}
}
                interaction_id.clear();
                interaction_id.clear();
persistent_memory = loadPersistentMemory(mem_path);
if (ui.tui_enabled) ui.history.clear();
appendUiMessage(ui, "[Conversation cleared]\n");
continue;
}
if (lower_cmd.rfind("/exec", 0) == 0) {
std::string script_out, script_err;
if (runSandboxedScript(cfg, trim(trimmed_line.substr(5)), script_out, script_err)) {
appendUiMessage(ui, "[Exec Output]\n" + script_out + "\n");
} else {
appendUiMessage(ui, "Error: " + script_err + "\n");
}
continue;
}
if (ui.tui_enabled) {
appendUiMessage(ui, "[" + cfg.user_id + "] > " + line + "\n");
}
std::string current_prompt = line;
long exec_steps = 0;
while (true) {
std::string reply, err;
if (!queryGemini(curl, headers, cfg, current_prompt, persistent_memory, interaction_id, reply, err)) {
appendUiMessage(ui, "Error: " + err + "\n");
break;
}
appendUiMessage(ui, "Gemibot > " + reply + "\n");
std::string ai_arg;
if (extractAiCommand(reply, "/remember", ai_arg)) {
if (appendPersistentMemory(mem_path, ai_arg, ai_arg.front() != '-')) {
persistent_memory = loadPersistentMemory(mem_path);
appendUiMessage(ui, "[Saved to memory.txt]\n");
}
break;
} else if (extractAiCommand(reply, "/exec", ai_arg) && exec_steps < cfg.max_exec_steps) {
++exec_steps;
std::string script_out, script_err;
if (runSandboxedScript(cfg, ai_arg, script_out, script_err)) {
appendUiMessage(ui, "[Exec Output]\n" + script_out + "\n");
current_prompt = "Output of /exec " + ai_arg + ":\n" + script_out + "\n\nSummarize this output concisely for the user. Do NOT run /exec again unless a different command is strictly needed.";
continue;
} else {
appendUiMessage(ui, "Error: " + script_err + "\n");
}
}
break;
}
}
if (ui.tui_enabled) restoreTerminalState();
} else {
std::string interaction_id;
std::string final_prompt = (!cli_prompt.empty() && !piped_input.empty())
? (cli_prompt + "\n\n---\n" + piped_input)
: (!cli_prompt.empty() ? cli_prompt : piped_input);
if (toLower(trim(final_prompt)).rfind("/exec", 0) == 0) {
std::string script_out, script_err;
if (runSandboxedScript(cfg, trim(trim(final_prompt).substr(5)), script_out, script_err)) {
std::cout << script_out << "\n";
} else {
std::cerr << "Error: " << script_err << "\n";
exit_code = 1;
}
} else {
std::string current_prompt = final_prompt;
long exec_steps = 0;
while (true) {
std::string reply, err;
if (!queryGemini(curl, headers, cfg, current_prompt, persistent_memory, interaction_id, reply, err)) {
std::cerr << "Error: " << err << "\n";
exit_code = 1;
break;
}
std::string ai_arg;
if (extractAiCommand(reply, "/exec", ai_arg) && exec_steps < cfg.max_exec_steps) {
++exec_steps;
std::string script_out, script_err;
if (runSandboxedScript(cfg, ai_arg, script_out, script_err)) {
current_prompt = "Output of /exec " + ai_arg + ":\n" + script_out +
"\n\nSummarize the answer concisely.";
continue;
} else {
std::cerr << "Error: " << script_err << "\n";
exit_code = 1;
break;
}
}
std::cout << reply << "\n";
break;
}
}
}
curl_slist_free_all(headers);
curl_easy_cleanup(curl);
return exit_code;
}
