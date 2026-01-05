#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <chrono>
#include <cerrno>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <boost/multiprecision/cpp_dec_float.hpp>
#include <boost/multiprecision/cpp_int.hpp>

#include <openssl/sha.h>

#include <endian.hpp>
#include <hex.h>

#include <rinhash/rinhash.h>

namespace {

struct Logger {
  std::ostream* console = nullptr; // required
  std::ofstream* file = nullptr;  // optional
  bool color_console = false;
};

struct Upstream {
  std::string host;
  std::string port;
};

static void usage(const char* argv0) {
  std::cerr
      << "Usage:\n"
  << "  " << argv0 << " <upstream_url> <local_port> [log_file]\n\n"
      << "Examples:\n"
      << "  " << argv0 << " stratum+tcp://pool.example.com:3333 4444 run.log\n"
  << "  " << argv0 << " pool.example.com:3333 4444 run.log\n"
  << "  " << argv0 << " pool.example.com:3333 4444\n";
}

static std::string now_utc_timestamp_ms() {
  using namespace std::chrono;
  const auto now = system_clock::now();
  const auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;

  std::time_t tt = system_clock::to_time_t(now);
  std::tm tm_utc{};
  gmtime_r(&tt, &tm_utc);

  std::ostringstream oss;
  oss << std::put_time(&tm_utc, "%Y-%m-%dT%H:%M:%S")
      << '.' << std::setw(3) << std::setfill('0') << ms.count() << 'Z';
  return oss.str();
}

static const char* ansi_color_for_origin(std::string_view origin) {
  // Requested mapping:
  // - pool: light green
  // - miner: bright red
  // - proxy: standard white
  if (origin == "pool") return "\x1b[92m";
  if (origin == "miner") return "\x1b[91m";
  if (origin == "proxy") return "\x1b[37m";
  return "\x1b[0m";
}

static void console_banner(Logger& logger, std::string_view msg) {
  if (!logger.console) return;
  if (logger.color_console) {
    (*logger.console) << "\x1b[97m" << msg << "\x1b[0m";
  } else {
    (*logger.console) << msg;
  }
  logger.console->flush();
}

static void log_line(Logger& logger, std::string_view origin, std::string_view payload) {
  const std::string ts = now_utc_timestamp_ms();

  std::string line;
  line.reserve(ts.size() + origin.size() + payload.size() + 3);
  line.append(ts);
  line.push_back('\t');
  line.append(origin);
  line.push_back('\t');
  line.append(payload);
  line.push_back('\n');

  if (logger.color_console) {
    // Colorize only the origin field to preserve readability.
    const char* c = ansi_color_for_origin(origin);
    const char* r = "\x1b[0m";

    std::string colored;
    colored.reserve(line.size() + 16);
    colored.append(c);
    colored.append(ts);
    colored.push_back('\t');
    colored.append(origin);
    colored.push_back('\t');
    colored.append(payload);
    colored.append(r);
    colored.push_back('\n');

    logger.console->write(colored.data(), (std::streamsize)colored.size());
    logger.console->flush();
  } else {
    logger.console->write(line.data(), (std::streamsize)line.size());
    logger.console->flush();
  }

  if (logger.file) {
    logger.file->write(line.data(), (std::streamsize)line.size());
    logger.file->flush();
  }
}

// -----------------------------
// Phase 2: share evaluation
// -----------------------------

struct BtcStratumJob {
  bool valid = false;

  std::string job_id;
  std::vector<uint8_t> prev_hash; // 32 bytes, as provided by pool
  std::string coinb1_hex;
  std::string coinb2_hex;
  std::vector<std::string> merkle_branch_hex;

  uint32_t version = 0;
  uint32_t nbits = 0;
  uint32_t ntime = 0;
  bool clean_jobs = false;
};

struct BtcStratumSession {
  bool has_extranonce1 = false;
  std::vector<uint8_t> extranonce1; // binary
  int extranonce2_size = 0;

  bool has_difficulty = false;
  double difficulty = 0.0;

  BtcStratumJob last_job;
};

static std::vector<uint8_t> sha256d(const std::vector<uint8_t>& input) {
  std::vector<uint8_t> hash(32);
  std::vector<uint8_t> temp(32);

  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  SHA256_Update(&ctx, input.data(), input.size());
  SHA256_Final(temp.data(), &ctx);

  SHA256_Init(&ctx);
  SHA256_Update(&ctx, temp.data(), temp.size());
  SHA256_Final(hash.data(), &ctx);

  return hash;
}

static std::vector<uint8_t> calculate_merkle_root(const std::vector<uint8_t>& coinbase,
                                                  const std::vector<std::string>& branches_hex) {
  std::vector<uint8_t> root = sha256d(coinbase);
  for (const auto& bh : branches_hex) {
    std::vector<uint8_t> branch(32);
    if (bh.size() != 64) {
      // Best-effort: ignore malformed branch.
      continue;
    }
    hexstrToBytes(bh, branch.data());

    std::vector<uint8_t> combined;
    combined.reserve(64);
    combined.insert(combined.end(), root.begin(), root.end());
    combined.insert(combined.end(), branch.begin(), branch.end());
    root = sha256d(combined);
  }
  return root;
}

static inline void diff_to_words(double difficulty, uint32_t target[8]) {
  memset(target, 0, 32);
  if (difficulty == 0.0) {
    memset(target, 0xff, 32);
    return;
  }

  int k;
  double diff = difficulty;
  for (k = 6; k > 0 && diff > 1.0; k--) {
    diff /= 4294967296.0;
  }

  uint64_t m = 4294901760.0 / diff;
  if (m == 0 && k == 6) {
    memset(target, 0xff, 32);
  } else {
    target[k] = (uint32_t)m;
    target[k + 1] = (uint32_t)(m >> 32);
  }
}

static boost::multiprecision::cpp_int u256_from_le_bytes(const uint8_t* bytes32) {
  using boost::multiprecision::cpp_int;
  cpp_int v = 0;
  for (int i = 31; i >= 0; --i) {
    v <<= 8;
    v |= (unsigned)bytes32[i];
  }
  return v;
}

static double share_difficulty_from_hash(const uint8_t hash32[32]) {
  using boost::multiprecision::cpp_dec_float_50;
  using boost::multiprecision::cpp_int;

  // Mirror tnn-miner's diff1 convention (see BTCStratum::diffToWords).
  // diff1 target is 0xffff0000 at word index 6 (little-endian word order).
  cpp_int diff1 = cpp_int(0xffff0000);
  diff1 <<= (32 * 6);

  cpp_int h = u256_from_le_bytes(hash32);
  if (h == 0) {
    return std::numeric_limits<double>::infinity();
  }

  cpp_dec_float_50 d = cpp_dec_float_50(diff1) / cpp_dec_float_50(h);
  return d.convert_to<double>();
}

static bool parse_hex_u32_le(const std::string& hex8, uint32_t& out_u32) {
  if (hex8.size() != 8) return false;
  uint8_t tmp[4];
  try {
    hexstrToBytes(hex8, tmp);
  } catch (...) {
    return false;
  }
  out_u32 = le32dec(tmp);
  return true;
}

namespace jsonmini {

enum class Type { Invalid, Null, Bool, Number, String, Array };

struct Value {
  Type type = Type::Invalid;
  std::string s;
  double num = 0.0;
  bool b = false;
  std::vector<Value> a;
};

static inline void skip_ws(const std::string& in, size_t& i) {
  while (i < in.size()) {
    const char c = in[i];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      ++i;
      continue;
    }
    break;
  }
}

static bool parse_string(const std::string& in, size_t& i, std::string& out) {
  skip_ws(in, i);
  if (i >= in.size() || in[i] != '"') return false;
  ++i;
  out.clear();
  while (i < in.size()) {
    char c = in[i++];
    if (c == '"') return true;
    if (c == '\\') {
      if (i >= in.size()) return false;
      char e = in[i++];
      switch (e) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u':
          // Best-effort: skip \uXXXX; insert placeholder.
          if (i + 4 <= in.size()) i += 4;
          out.push_back('?');
          break;
        default:
          out.push_back(e);
          break;
      }
    } else {
      out.push_back(c);
    }
  }
  return false;
}

static bool parse_number(const std::string& in, size_t& i, double& out) {
  skip_ws(in, i);
  size_t start = i;
  if (i < in.size() && (in[i] == '-' || in[i] == '+')) ++i;
  bool any = false;
  while (i < in.size() && (in[i] >= '0' && in[i] <= '9')) {
    ++i;
    any = true;
  }
  if (i < in.size() && in[i] == '.') {
    ++i;
    while (i < in.size() && (in[i] >= '0' && in[i] <= '9')) {
      ++i;
      any = true;
    }
  }
  if (i < in.size() && (in[i] == 'e' || in[i] == 'E')) {
    ++i;
    if (i < in.size() && (in[i] == '-' || in[i] == '+')) ++i;
    while (i < in.size() && (in[i] >= '0' && in[i] <= '9')) {
      ++i;
      any = true;
    }
  }
  if (!any) return false;
  try {
    out = std::stod(in.substr(start, i - start));
  } catch (...) {
    out = 0.0;
  }
  return true;
}

static bool parse_literal(const std::string& in, size_t& i, const char* lit) {
  skip_ws(in, i);
  const size_t n = strlen(lit);
  if (i + n > in.size()) return false;
  if (in.compare(i, n, lit) != 0) return false;
  i += n;
  return true;
}

static bool parse_value(const std::string& in, size_t& i, Value& out);

static bool parse_array(const std::string& in, size_t& i, std::vector<Value>& out) {
  skip_ws(in, i);
  if (i >= in.size() || in[i] != '[') return false;
  ++i;
  out.clear();
  skip_ws(in, i);
  if (i < in.size() && in[i] == ']') {
    ++i;
    return true;
  }
  for (;;) {
    Value v;
    if (!parse_value(in, i, v)) return false;
    out.emplace_back(std::move(v));
    skip_ws(in, i);
    if (i >= in.size()) return false;
    if (in[i] == ',') {
      ++i;
      continue;
    }
    if (in[i] == ']') {
      ++i;
      return true;
    }
    return false;
  }
}

static bool parse_value(const std::string& in, size_t& i, Value& out) {
  skip_ws(in, i);
  if (i >= in.size()) return false;

  if (in[i] == '"') {
    out.type = Type::String;
    return parse_string(in, i, out.s);
  }
  if (in[i] == '[') {
    out.type = Type::Array;
    return parse_array(in, i, out.a);
  }
  if (in[i] == '{') {
    // We don't need nested objects for Stratum messages; skip it safely.
    int depth = 0;
    while (i < in.size()) {
      char c = in[i++];
      if (c == '"') {
        std::string tmp;
        --i;
        if (!parse_string(in, i, tmp)) return false;
        continue;
      }
      if (c == '{') depth++;
      if (c == '}') {
        depth--;
        if (depth <= 0) break;
      }
    }
    out.type = Type::Invalid;
    return true;
  }

  if (parse_literal(in, i, "true")) {
    out.type = Type::Bool;
    out.b = true;
    return true;
  }
  if (parse_literal(in, i, "false")) {
    out.type = Type::Bool;
    out.b = false;
    return true;
  }
  if (parse_literal(in, i, "null")) {
    out.type = Type::Null;
    return true;
  }

  double d = 0.0;
  if (parse_number(in, i, d)) {
    out.type = Type::Number;
    out.num = d;
    return true;
  }

  out.type = Type::Invalid;
  return false;
}

static bool find_key_value_start(const std::string& in, const char* key, size_t& out_pos) {
  const std::string needle = std::string("\"") + key + "\"";
  size_t pos = in.find(needle);
  if (pos == std::string::npos) return false;
  pos += needle.size();
  skip_ws(in, pos);
  if (pos >= in.size() || in[pos] != ':') return false;
  ++pos;
  out_pos = pos;
  return true;
}

static bool get_string_field(const std::string& in, const char* key, std::string& out) {
  size_t pos = 0;
  if (!find_key_value_start(in, key, pos)) return false;
  return parse_string(in, pos, out);
}

static bool get_array_field(const std::string& in, const char* key, std::vector<Value>& out) {
  size_t pos = 0;
  if (!find_key_value_start(in, key, pos)) return false;
  return parse_array(in, pos, out);
}

} // namespace jsonmini

static void handle_pool_line_phase2(BtcStratumSession& sess, Logger& log,
                                   const std::string& payload) {
  std::string method;
  (void)jsonmini::get_string_field(payload, "method", method);

  // mining.set_difficulty
  try {
    if (method == "mining.set_difficulty") {
      std::vector<jsonmini::Value> params;
      if (jsonmini::get_array_field(payload, "params", params) && !params.empty() &&
          params[0].type == jsonmini::Type::Number) {
        sess.difficulty = params[0].num;
        sess.has_difficulty = true;
        std::ostringstream oss;
        oss << "{\"type\":\"pool_difficulty\",\"difficulty\":" << std::setprecision(12) << sess.difficulty << "}";
        log_line(log, "proxy", oss.str());
      }
      return;
    }
  } catch (...) {
  }

  // Response to mining.subscribe: capture extranonce1 and extranonce2_size.
  try {
    std::vector<jsonmini::Value> result;
    if (jsonmini::get_array_field(payload, "result", result) && result.size() >= 3 &&
        result[1].type == jsonmini::Type::String && result[2].type == jsonmini::Type::Number) {
      std::string en1 = result[1].s;
      int en2sz = (int)result[2].num;
      if (!en1.empty() && en2sz > 0) {
        sess.extranonce1.resize(en1.size() / 2);
        hexstrToBytes(en1, sess.extranonce1.data());
        sess.extranonce2_size = en2sz;
        sess.has_extranonce1 = true;
        std::ostringstream oss;
        oss << "{\"type\":\"subscribe_result\",\"extranonce1_hex\":\"" << en1
            << "\",\"extranonce2_size\":" << sess.extranonce2_size << "}";
        log_line(log, "proxy", oss.str());
      }
    }
  } catch (...) {
  }

  // mining.notify (BTC-family)
  try {
    if (method == "mining.notify") {
      std::vector<jsonmini::Value> params;
      if (!jsonmini::get_array_field(payload, "params", params)) return;
      if (params.size() < 9) return;
      if (params[0].type != jsonmini::Type::String) return;
      if (params[1].type != jsonmini::Type::String) return;
      if (params[2].type != jsonmini::Type::String) return;
      if (params[3].type != jsonmini::Type::String) return;
      if (params[4].type != jsonmini::Type::Array) return;
      if (params[5].type != jsonmini::Type::String) return;
      if (params[6].type != jsonmini::Type::String) return;
      if (params[7].type != jsonmini::Type::String) return;

      BtcStratumJob job;
      job.job_id = params[0].s;

      std::string prev_hex = params[1].s;
      job.prev_hash.resize(32);
      if (prev_hex.size() != 64) return;
      hexstrToBytes(prev_hex, job.prev_hash.data());

      job.coinb1_hex = params[2].s;
      job.coinb2_hex = params[3].s;

      job.merkle_branch_hex.clear();
      for (const auto& e : params[4].a) {
        if (e.type == jsonmini::Type::String) job.merkle_branch_hex.emplace_back(e.s);
      }

      // version, nbits, ntime are hex strings in little-endian byte order in BTCStratum.
      if (!parse_hex_u32_le(params[5].s, job.version)) return;
      if (!parse_hex_u32_le(params[6].s, job.nbits)) return;
      if (!parse_hex_u32_le(params[7].s, job.ntime)) return;
      job.clean_jobs = (params[8].type == jsonmini::Type::Bool) ? params[8].b : false;
      job.valid = true;

      sess.last_job = std::move(job);

      std::ostringstream oss;
      oss << "{\"type\":\"job_cached\",\"job_id\":\"" << sess.last_job.job_id
          << "\",\"clean_jobs\":" << (sess.last_job.clean_jobs ? "true" : "false") << "}";
      log_line(log, "proxy", oss.str());
      return;
    }
  } catch (...) {
  }
}

static void handle_miner_line_phase2(BtcStratumSession& sess, Logger& log,
                                    const std::string& payload) {
  std::string method;
  if (!jsonmini::get_string_field(payload, "method", method)) return;
  if (method != "mining.submit") return;

  try {
    std::vector<jsonmini::Value> params;
    if (!jsonmini::get_array_field(payload, "params", params)) return;
    if (params.size() < 5) return;
    if (params[0].type != jsonmini::Type::String) return;
    if (params[1].type != jsonmini::Type::String) return;
    if (params[2].type != jsonmini::Type::String) return;
    if (params[3].type != jsonmini::Type::String) return;
    if (params[4].type != jsonmini::Type::String) return;

    const std::string worker = params[0].s;
    const std::string job_id = params[1].s;
    const std::string extranonce2_hex = params[2].s;
    const std::string ntime_hex = params[3].s;
    const std::string nonce_hex = params[4].s;

    if (!sess.last_job.valid) {
      log_line(log, "proxy", "{\"type\":\"share_eval\",\"error\":\"no_cached_job\"}");
      return;
    }
    if (!sess.has_extranonce1) {
      log_line(log, "proxy", "{\"type\":\"share_eval\",\"error\":\"missing_extranonce1\"}");
      return;
    }
    if (job_id != sess.last_job.job_id) {
      std::ostringstream oss;
      oss << "{\"type\":\"share_eval\",\"error\":\"job_id_mismatch\",\"submit_job_id\":\"" << job_id
          << "\",\"cached_job_id\":\"" << sess.last_job.job_id << "\"}";
      log_line(log, "proxy", oss.str());
      // Best-effort: continue with cached job anyway.
    }

    // Assemble coinbase = coinb1 + extranonce1 + extranonce2 + coinb2
    const std::string coinbase_hex = sess.last_job.coinb1_hex + hexStr(sess.extranonce1.data(), sess.extranonce1.size()) + extranonce2_hex + sess.last_job.coinb2_hex;
    std::vector<uint8_t> coinbase(coinbase_hex.size() / 2);
    hexstrToBytes(coinbase_hex, coinbase.data());

    std::vector<uint8_t> merkle_root = calculate_merkle_root(coinbase, sess.last_job.merkle_branch_hex);

    // Build block header in ENDIAN_SWAP_32_BE style (matches tnn-miner Scrypt-family layout).
    // Layout: version(4) prevhash(32) merkleroot(32) ntime(4) nbits(4) nonce(4)
    std::array<uint8_t, 80> hdr{};
    be32enc(hdr.data() + 0, sess.last_job.version);

    // swap_prev_hash = true
    for (int i = 0; i < 8; i++) {
      be32enc(hdr.data() + 4 + i * 4, ((uint32_t*)sess.last_job.prev_hash.data())[i]);
    }

    // swap_merkle_root = false
    memcpy(hdr.data() + 36, merkle_root.data(), 32);

    // ntime/nbits: start from notify-provided values.
    be32enc(hdr.data() + 68, sess.last_job.ntime);
    be32enc(hdr.data() + 72, sess.last_job.nbits);

    // Overlay submitted nTime and nonce (hex strings interpreted as 32-bit values).
    // Pools serialize these into the header using little-endian encoding.
    if (ntime_hex.size() == 8) {
      uint32_t nt = (uint32_t)std::stoul(ntime_hex, nullptr, 16);
      uint8_t b[4];
      le32enc(b, nt);
      memcpy(hdr.data() + 68, b, 4);
    }
    if (nonce_hex.size() == 8) {
      uint32_t nn = (uint32_t)std::stoul(nonce_hex, nullptr, 16);
      uint8_t b[4];
      le32enc(b, nn);
      memcpy(hdr.data() + 76, b, 4);
    }

    // Compute RinHash.
    blake3_hasher prefix;
    blake3_hasher_init(&prefix);
    blake3_hasher_update(&prefix, hdr.data(), 64);

    uint8_t hash32[32];
    RinHash::hash(hash32, hdr.data(), &prefix);

    const double share_diff = share_difficulty_from_hash(hash32);

    bool meets_pool_diff = false;
    if (sess.has_difficulty) {
      uint32_t target_words[8];
      diff_to_words(sess.difficulty, target_words);
      meets_pool_diff = RinHash::checkHash(hash32, target_words);
    }

    std::ostringstream oss;
    oss << "{\"type\":\"share_eval\""
        << ",\"worker\":\"" << worker << "\""
        << ",\"job_id\":\"" << job_id << "\""
        << ",\"extranonce2\":\"" << extranonce2_hex << "\""
        << ",\"ntime\":\"" << ntime_hex << "\""
        << ",\"nonce\":\"" << nonce_hex << "\""
        << ",\"hash_hex\":\"" << hexStr(hash32, 32) << "\""
        << ",\"difficulty\":" << std::setprecision(12) << share_diff;

    if (sess.has_difficulty) {
      oss << ",\"pool_difficulty\":" << std::setprecision(12) << sess.difficulty
          << ",\"meets_pool_difficulty\":" << (meets_pool_diff ? "true" : "false");
    }
    oss << "}";
    log_line(log, "proxy", oss.str());
  } catch (...) {
    // Don't let parsing/compute errors break the proxy.
  }
}

static std::string trim(std::string s) {
  auto is_space = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
  while (!s.empty() && is_space((unsigned char)s.front())) s.erase(s.begin());
  while (!s.empty() && is_space((unsigned char)s.back())) s.pop_back();
  return s;
}

static std::optional<Upstream> parse_upstream(std::string input) {
  input = trim(std::move(input));
  if (input.empty()) return std::nullopt;

  // Accept:
  // - stratum+tcp://host:port
  // - tcp://host:port
  // - host:port
  const std::string_view prefixes[] = {"stratum+tcp://", "tcp://"};
  for (auto p : prefixes) {
    if (input.rfind(std::string(p), 0) == 0) {
      input.erase(0, p.size());
      break;
    }
  }

  // Very simple host:port split (IPv6 in [] is supported).
  std::string host;
  std::string port;
  if (!input.empty() && input.front() == '[') {
    auto close = input.find(']');
    if (close == std::string::npos) return std::nullopt;
    host = input.substr(1, close - 1);
    if (close + 1 >= input.size() || input[close + 1] != ':') return std::nullopt;
    port = input.substr(close + 2);
  } else {
    auto pos = input.rfind(':');
    if (pos == std::string::npos) return std::nullopt;
    host = input.substr(0, pos);
    port = input.substr(pos + 1);
  }

  host = trim(std::move(host));
  port = trim(std::move(port));
  if (host.empty() || port.empty()) return std::nullopt;
  return Upstream{host, port};
}

static int set_reuseaddr(int fd) {
  int opt = 1;
  return setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
}

static int listen_on_port(uint16_t port) {
  int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) return -1;

  (void)set_reuseaddr(fd);

  // Dual-stack: allow IPv4-mapped connections too.
  int v6only = 0;
  (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));

  sockaddr_in6 addr{};
  addr.sin6_family = AF_INET6;
  addr.sin6_addr = in6addr_any;
  addr.sin6_port = htons(port);

  if (::bind(fd, (sockaddr*)&addr, sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }

  if (::listen(fd, 16) != 0) {
    ::close(fd);
    return -1;
  }

  return fd;
}

static int connect_to_host(const std::string& host, const std::string& port) {
  addrinfo hints{};
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = AF_UNSPEC;

  addrinfo* res = nullptr;
  if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) {
    return -1;
  }

  int fd = -1;
  for (addrinfo* it = res; it != nullptr; it = it->ai_next) {
    fd = ::socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd < 0) continue;

    if (::connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
      break;
    }

    ::close(fd);
    fd = -1;
  }

  ::freeaddrinfo(res);
  return fd;
}

struct StreamState {
  std::string line_buf;                // accumulates until '\n'
  std::vector<uint8_t> pending_send;   // bytes queued to send
  bool eof = false;
};

static void append_log_and_handle_lines(StreamState& st,
                                        Logger& log,
                                        BtcStratumSession* phase2,
                                        std::string_view origin,
                                        const uint8_t* data,
                                        size_t len) {
  // Preserve all bytes exactly; determine message boundaries by '\n'.
  // Payload logged excludes the terminating '\n'.
  for (size_t i = 0; i < len; ++i) {
    const char c = (char)data[i];
    if (c == '\n') {
      log_line(log, origin, st.line_buf);

      if (phase2) {
        const std::string line = st.line_buf;
        if (origin == "pool") {
          handle_pool_line_phase2(*phase2, log, line);
        } else if (origin == "miner") {
          handle_miner_line_phase2(*phase2, log, line);
        }
      }

      st.line_buf.clear();
    } else {
      st.line_buf.push_back(c);
    }
  }
}

static void flush_partial_line(StreamState& st, Logger& log, std::string_view origin) {
  if (!st.line_buf.empty()) {
    log_line(log, origin, st.line_buf);
    st.line_buf.clear();
  }
}

static bool recv_into(int fd,
                      StreamState& in,
                      StreamState& out,
                      Logger& log,
                      BtcStratumSession* phase2,
                      std::string_view origin_for_log) {
  uint8_t buf[64 * 1024];
  ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
  if (n == 0) {
    in.eof = true;
    return false;
  }
  if (n < 0) {
    if (errno == EINTR) return true;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
    in.eof = true;
    return false;
  }

  // Log message boundaries on the *incoming* side.
  append_log_and_handle_lines(in, log, phase2, origin_for_log, buf, (size_t)n);

  // Forward bytes unchanged.
  out.pending_send.insert(out.pending_send.end(), buf, buf + n);
  return true;
}

static bool send_pending(int fd, StreamState& st) {
  if (st.pending_send.empty()) return true;
  ssize_t n = ::send(fd, st.pending_send.data(), st.pending_send.size(), MSG_NOSIGNAL);
  if (n < 0) {
    if (errno == EINTR) return true;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
    return false;
  }
  if (n == 0) return true;
  st.pending_send.erase(st.pending_send.begin(), st.pending_send.begin() + n);
  return true;
}

} // namespace

int main(int argc, char** argv) {
  if (argc != 3 && argc != 4) {
    usage(argv[0]);
    return 2;
  }

  const std::string upstream_arg = argv[1];
  const std::string local_port_arg = argv[2];
  const bool want_file_log = (argc == 4);
  const std::string log_file = want_file_log ? argv[3] : "";

  auto upstream = parse_upstream(upstream_arg);
  if (!upstream) {
    std::cerr << "Invalid upstream URL: " << upstream_arg << "\n";
    return 2;
  }

  uint16_t listen_port = 0;
  try {
    int p = std::stoi(local_port_arg);
    if (p <= 0 || p > 65535) throw std::out_of_range("port");
    listen_port = (uint16_t)p;
  } catch (...) {
    std::cerr << "Invalid local port: " << local_port_arg << "\n";
    return 2;
  }

  std::optional<std::ofstream> file_log;
  if (want_file_log) {
    file_log.emplace(log_file, std::ios::binary | std::ios::trunc);
    if (!file_log->is_open()) {
      std::cerr << "Failed to open log file: " << log_file << "\n";
      return 2;
    }
  }

  Logger logger;
  logger.console = &std::cout;
  logger.file = want_file_log ? &(*file_log) : nullptr;
  logger.color_console = (::isatty(STDOUT_FILENO) == 1);

  int lfd = listen_on_port(listen_port);
  if (lfd < 0) {
    std::cerr << "Failed to listen on port " << listen_port << " (errno=" << errno << ")\n";
    return 1;
  }

  {
    std::ostringstream oss;
    oss << "RinPool-Proxy listening on port " << listen_port << "\n";
    console_banner(logger, oss.str());
  }
  log_line(logger, "proxy", "listening");

  int cfd = -1;
  int pfd = -1;

  StreamState miner_in, miner_out;
  StreamState pool_in, pool_out;

  BtcStratumSession phase2_sess;

  auto close_client_and_pool = [&]() {
    if (cfd >= 0) ::close(cfd);
    if (pfd >= 0) ::close(pfd);
    cfd = -1;
    pfd = -1;
    miner_in = StreamState{};
    miner_out = StreamState{};
    pool_in = StreamState{};
    pool_out = StreamState{};
  };

  for (;;) {
    std::vector<pollfd> fds;
    fds.reserve(3);

    pollfd p{};
    p.fd = lfd;
    p.events = POLLIN;
    fds.push_back(p);

    if (cfd >= 0) {
      pollfd a{};
      a.fd = cfd;
      a.events = POLLIN;
      if (!miner_out.pending_send.empty()) a.events |= POLLOUT;
      fds.push_back(a);
    }

    if (pfd >= 0) {
      pollfd b{};
      b.fd = pfd;
      b.events = POLLIN;
      if (!pool_out.pending_send.empty()) b.events |= POLLOUT;
      fds.push_back(b);
    }

    int rc = ::poll(fds.data(), (nfds_t)fds.size(), 250);
    if (rc < 0) {
      if (errno == EINTR) continue;
      std::cerr << "poll failed (errno=" << errno << ")\n";
      break;
    }

    // Accept a single miner connection. If already connected, immediately close new ones.
    if (!fds.empty() && (fds[0].revents & POLLIN)) {
      sockaddr_storage ss{};
      socklen_t slen = sizeof(ss);
      int nfd = ::accept(lfd, (sockaddr*)&ss, &slen);
      if (nfd >= 0) {
        if (cfd >= 0) {
          ::close(nfd);
        } else {
          cfd = nfd;
          pfd = connect_to_host(upstream->host, upstream->port);
          if (pfd < 0) {
            log_line(logger, "proxy", "upstream_connect_failed");
            ::close(cfd);
            cfd = -1;
          } else {
            log_line(logger, "proxy", "session_start");
          }
        }
      }
    }

    // If not connected, continue waiting.
    if (cfd < 0 || pfd < 0) {
      continue;
    }

    // Identify indices for client/pool in fds.
    // fds[0] is listen socket.
    int idx_client = 1;
    int idx_pool = 2;

    bool ok = true;

    if ((fds[idx_client].revents & POLLIN) != 0) {
      ok = recv_into(cfd, miner_in, pool_out, logger, &phase2_sess, "miner");
      if (!ok) {
        flush_partial_line(miner_in, logger, "miner");
      }
    }

    if (ok && (fds[idx_pool].revents & POLLIN) != 0) {
      ok = recv_into(pfd, pool_in, miner_out, logger, &phase2_sess, "pool");
      if (!ok) {
        flush_partial_line(pool_in, logger, "pool");
      }
    }

    if (ok && (fds[idx_pool].revents & POLLOUT) != 0) {
      ok = send_pending(pfd, pool_out);
    }

    if (ok && (fds[idx_client].revents & POLLOUT) != 0) {
      ok = send_pending(cfd, miner_out);
    }

    if (!ok || (fds[idx_client].revents & (POLLERR | POLLHUP | POLLNVAL)) ||
        (fds[idx_pool].revents & (POLLERR | POLLHUP | POLLNVAL))) {
      flush_partial_line(miner_in, logger, "miner");
      flush_partial_line(pool_in, logger, "pool");
      log_line(logger, "proxy", "session_end");
      close_client_and_pool();
    }
  }

  if (cfd >= 0) ::close(cfd);
  if (pfd >= 0) ::close(pfd);
  ::close(lfd);
  return 0;
}
