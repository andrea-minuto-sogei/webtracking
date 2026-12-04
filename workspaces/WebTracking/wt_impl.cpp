// C++ Standard Library
#include <string>
#include <format>
#include <regex>
#include <chrono>
#include <list>
#include <cstdarg>
#include <cstring>
#include <set>
#include <unordered_set>

namespace
{
   const std::regex format_re { R"(%(#)?(?:([0-9]+?(?![fFcp]))|([0-9]*?).?([0-9]+?)(?=[fF]))?(l{1,2}|h{1,2}(?=[dioxXub]))?([csdioxXubfFp]))" };
   constexpr std::string_view cookie_pattern { R"(\b{}=[^;]+(?:; )?)" };
   constexpr std::string_view set_cookie_pattern { R"(\b{}=[^;]+;?(?: Domain=[^;]+;?| Expires=[^;]+;?| HttpOnly;?| Max-Age=[^;]+;?| Partitioned;?| Path=[^;]+;?| Secure;?| SameSite=[^;]+;?)*\s*)" };
   constexpr std::string_view parameter_pattern { R"(\b{0}=.+?&|&{0}=[^&]+$|^{0}=.+$)" };
   constexpr std::string_view header_pattern { R"(\b{}:\s*.+\r?\n)" };
   
   std::list<std::regex> cookies_re {};
   std::list<std::regex> set_cookies_re {};
   std::list<std::regex> parameters_re {};
   std::list<std::regex> headers_re {};
}

// https://en.cppreference.com/w/c/io/fprintf
// https://en.cppreference.com/w/cpp/utility/format/spec
static std::string format_string(const char *format, ...)
{
   std::va_list args;
   va_start(args, format);

   std::string fmt { format };
   auto fmt_begin = std::sregex_iterator(fmt.begin(), fmt.end(), format_re);
   auto fmt_end = std::sregex_iterator();

   std::string formatted;
   std::string suffix;
   for (std::sregex_iterator spec = fmt_begin; spec != fmt_end; ++spec)
   {
      formatted.append(spec->prefix());

      const std::string &pound = spec->str(1);
      const std::string &width = spec->str(2);
      const std::string &f_width = spec->str(3);
      const std::string &f_precision = spec->str(4);
      const std::string &ext = spec->str(5);
      const std::string &type = spec->str(6);

      // width
      int w = 0, p = 0;
      bool fill_with_zero = false;

      if (type == "f" || type == "F")
      {
         if (!f_width.empty()) w = std::stoi(f_width);
         if (!f_precision.empty()) p = std::stoi(f_precision);
      }
      else
      {
         if (width.length() > 1 && width[0] == '0')
         {
            fill_with_zero = true;
            w = std::stoi(width.substr(1));
         }
         else
         {
            w = width.empty() ? 0 : std::stoi(width);
         }
      }

      bool is_pound = pound == "#";

      if (type == "d" || type == "i")
      {
         if (ext.empty())
         {
            int i = va_arg(args, int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", i, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", i, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", i, w));
            else formatted.append(std::format("{:{}d}", i, w));
         }
         else if (ext == "h")
         {
            short s = va_arg(args, int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", s, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", s, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", s, w));
            else formatted.append(std::format("{:{}d}", s, w));
         }
         else if (ext == "hh")
         {
            char c = va_arg(args, int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", c, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", c, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", c, w));
            else formatted.append(std::format("{:{}d}", c, w));
         }
         else if (ext == "l")
         {
            long l = va_arg(args, long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", l, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", l, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", l, w));
            else formatted.append(std::format("{:{}d}", l, w));
         }
         else if (ext == "ll")
         {
            long long ll = va_arg(args, long long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", ll, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", ll, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", ll, w));
            else formatted.append(std::format("{:{}d}", ll, w));
         }
      }
      else if (type == "x")
      {
         if (ext.empty())
         {
            unsigned int i = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}x}", i, w));
            else if (fill_with_zero) formatted.append(std::format("{:{}x}", i, w));
            else if (is_pound) formatted.append(std::format("{:#{}x}", i, w));
            else formatted.append(std::format("{:{}x}", i, w));
         }
         else if (ext == "h")
         {
            unsigned short s = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}x}", s, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}x}", s, w));
            else if (is_pound) formatted.append(std::format("{:#{}x}", s, w));
            else formatted.append(std::format("{:{}x}", s, w));
         }
         else if (ext == "hh")
         {
            unsigned char c = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}x}", c, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}x}", c, w));
            else if (is_pound) formatted.append(std::format("{:#{}x}", c, w));
            else formatted.append(std::format("{:{}x}", c, w));
         }
         else if (ext == "l")
         {
            unsigned long l = va_arg(args, unsigned long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}x}", l, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}x}", l, w));
            else if (is_pound) formatted.append(std::format("{:#{}x}", l, w));
            else formatted.append(std::format("{:{}x}", l, w));
         }
         else if (ext == "ll")
         {
            unsigned long long ll = va_arg(args, unsigned long long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}x}", ll, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}x}", ll, w));
            else if (is_pound) formatted.append(std::format("{:#{}x}", ll, w));
            else formatted.append(std::format("{:{}x}", ll, w));
         }
      }
      else if (type == "X")
      {
         if (ext.empty())
         {
            unsigned int i = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}X}", i, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}X}", i, w));
            else if (is_pound) formatted.append(std::format("{:#{}X}", i, w));
            else formatted.append(std::format("{:{}X}", i, w));
         }
         else if (ext == "h")
         {
            unsigned short s = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}X}", s, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}X}", s, w));
            else if (is_pound) formatted.append(std::format("{:#{}X}", s, w));
            else formatted.append(std::format("{:{}X}", s, w));
         }
         else if (ext == "hh")
         {
            unsigned char c = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}X}", c, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}X}", c, w));
            else if (is_pound) formatted.append(std::format("{:#{}X}", c, w));
            else formatted.append(std::format("{:{}X}", c, w));
         }
         else if (ext == "l")
         {
            unsigned long l = va_arg(args, unsigned long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}X}", l, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}X}", l, w));
            else if (is_pound) formatted.append(std::format("{:#{}X}", l, w));
            else formatted.append(std::format("{:{}X}", l, w));
         }
         else if (ext == "ll")
         {
            unsigned long long ll = va_arg(args, unsigned long long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}X}", ll, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}X}", ll, w));
            else if (is_pound) formatted.append(std::format("{:#{}X}", ll, w));
            else formatted.append(std::format("{:{}X}", ll, w));
         }
      }
      else if (type == "o")
      {
         if (ext.empty())
         {
            unsigned int i = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}o}", i, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}o}", i, w));
            else if (is_pound) formatted.append(std::format("{:#{}o}", i, w));
            else formatted.append(std::format("{:{}o}", i, w));
         }
         else if (ext == "h")
         {
            unsigned short s = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}o}", s, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}o}", s, w));
            else if (is_pound) formatted.append(std::format("{:#{}o}", s, w));
            else formatted.append(std::format("{:{}o}", s, w));
         }
         else if (ext == "hh")
         {
            unsigned char c = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}o}", c, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}o}", c, w));
            else if (is_pound) formatted.append(std::format("{:#{}o}", c, w));
            else formatted.append(std::format("{:{}o}", c, w));
         }
         else if (ext == "l")
         {
            unsigned long l = va_arg(args, unsigned long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}o}", l, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}o}", l, w));
            else if (is_pound) formatted.append(std::format("{:#{}o}", l, w));
            else formatted.append(std::format("{:{}o}", l, w));
         }
         else if (ext == "ll")
         {
            unsigned long long ll = va_arg(args, unsigned long long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}o}", ll, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}o}", ll, w));
            else if (is_pound) formatted.append(std::format("{:#{}o}", ll, w));
            else formatted.append(std::format("{:{}o}", ll, w));
         }
      }
      else if (type == "b")
      {
         if (ext.empty())
         {
            unsigned int i = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}b}", i, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}b}", i, w));
            else if (is_pound) formatted.append(std::format("{:#{}b}", i, w));
            else formatted.append(std::format("{:{}b}", i, w));
         }
         else if (ext == "h")
         {
            unsigned short s = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}b}", s, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}b}", s, w));
            else if (is_pound) formatted.append(std::format("{:#{}b}", s, w));
            else formatted.append(std::format("{:{}b}", s, w));
         }
         else if (ext == "hh")
         {
            unsigned char c = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}b}", c, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}b}", c, w));
            else if (is_pound) formatted.append(std::format("{:#{}b}", c, w));
            else formatted.append(std::format("{:{}b}", c, w));
         }
         else if (ext == "l")
         {
            unsigned long l = va_arg(args, unsigned long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}b}", l, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}b}", l, w));
            else if (is_pound) formatted.append(std::format("{:#{}b}", l, w));
            else formatted.append(std::format("{:{}b}", l, w));
         }
         else if (ext == "ll")
         {
            unsigned long long ll = va_arg(args, unsigned long long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:#0{}b}", ll, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}b}", ll, w));
            else if (is_pound) formatted.append(std::format("{:#{}b}", ll, w));
            else formatted.append(std::format("{:{}b}", ll, w));
         }
      }
      else if (type == "u")
      {
         if (ext.empty())
         {
            unsigned int i = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", i, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", i, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", i, w));
            else formatted.append(std::format("{:{}d}", i, w));
         }
         else if (ext == "h")
         {
            unsigned short s = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", s, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", s, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", s, w));
            else formatted.append(std::format("{:{}d}", s, w));
         }
         else if (ext == "hh")
         {
            unsigned char c = va_arg(args, unsigned int);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", c, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", c, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", c, w));
            else formatted.append(std::format("{:{}d}", c, w));
         }
         else if (ext == "l")
         {
            unsigned long l = va_arg(args, unsigned long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", l, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", l, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", l, w));
            else formatted.append(std::format("{:{}d}", l, w));
         }
         else if (ext == "ll")
         {
            unsigned long long ll = va_arg(args, unsigned long long);
            if (fill_with_zero && is_pound) formatted.append(std::format("{:+0{}d}", ll, w));
            else if (fill_with_zero) formatted.append(std::format("{:0{}d}", ll, w));
            else if (is_pound) formatted.append(std::format("{:+{}d}", ll, w));
            else formatted.append(std::format("{:{}d}", ll, w));
         }
      }
      else if (type == "f" || type == "F")
      {
         double d = va_arg(args, double);
         if (p == 0) formatted.append(std::format("{:{}f}", d, w));
         else formatted.append(std::format("{:{}.{}f}", d, w, p));
      }
      else if (type == "s")
      {
         const char *str = va_arg(args, const char *);
         formatted.append(std::format("{:{}s}", str, w));
      }
      else if (type == "c")
      {
         char c = va_arg(args, int);
         formatted.append(std::format("{:c}", c));
      }
      else if (type == "p")
      {
         void *v = va_arg(args, void *);
         formatted.append(std::format("{:p}", v));
      }

      suffix.assign(spec->suffix());
   }

   va_end(args);

   if (!suffix.empty()) formatted.append(suffix);

   return formatted;
}

namespace
{
   constexpr char base64set[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

   inline size_t basepos(char c, const char *base) noexcept
   {
      const char *t = std::strchr(base, c);
      if (!t) return 255;
      return t - base;
   }

   inline size_t base64len(size_t inlen) noexcept
   {
      bool remainder = inlen % 3;
      return ((inlen / 3) + remainder) * 4;
   }
}

static std::string base64(bool encode, const char *base, const std::string &input) noexcept
{
   if (input.empty()) return {};

   if (encode)
   {
      auto inlen = input.length();
      auto outlen = base64len(inlen);

      std::string encoded(outlen, '=');

      for (size_t i = 0; i < inlen / 3; ++i)
      {
         auto pi = i * 3;
         auto po = i * 4;

         unsigned char a = (input[pi] >> 2) & 63;
         unsigned char b = ((input[pi] & 3) << 4) + ((input[pi + 1] >> 4) & 15);
         unsigned char c = ((input[pi + 1] & 15) << 2) + ((input[pi + 2] >> 6) & 3);
         unsigned char d = input[pi + 2] & 63;

         encoded[po] = base[a];
         encoded[po + 1] = base[b];
         encoded[po + 2] = base[c];
         encoded[po + 3] = base[d];
      }

      auto r = inlen % 3;

      if (r == 1)
      {
         unsigned char a = (input[inlen - 1] >> 2) & 63;
         unsigned char b = ((input[inlen - 1] & 3) << 4);
         encoded[outlen - 4] = base[a];
         encoded[outlen - 3] = base[b];
      }
      else if (r == 2)
      {
         unsigned char a = (input[inlen - 2] >> 2) & 63;
         unsigned char b = ((input[inlen - 2] & 3) << 4) + ((input[inlen - 1] >> 4) & 15);
         unsigned char c = ((input[inlen - 1] & 15) << 2);
         encoded[outlen - 4] = base[a];
         encoded[outlen - 3] = base[b];
         encoded[outlen - 2] = base[c];
      }

      return encoded;
   }
   else
   {
      std::string decoded;

      size_t inlen = input.length(), skip = 0;
      if (inlen % 4) return {};
      while (input[inlen - 1 - skip] == '=') ++skip;

      for (size_t i = 0; i < (inlen - skip) / 4; ++i)
      {
         auto p0 = basepos(input[i * 4], base);
         auto p1 = basepos(input[i * 4 + 1], base);
         auto p2 = basepos(input[i * 4 + 2], base);
         auto p3 = basepos(input[i * 4 + 3], base);

         if (p0 == 255 || p1 == 255 || p2 == 255 || p3 == 255) return std::string();

         unsigned char b1 = (p0 << 2) + ((p1 & 48) >> 4);
         unsigned char b2 = ((p1 & 15) << 4) + ((p2 & 60) >> 2);
         unsigned char b3 = ((p2 & 3) << 6) + p3;

         decoded.append(1, b1).append(1, b2).append(1, b3);
      }

      if (skip == 1)
      {
         auto p0 = basepos(input[inlen - 4], base);
         auto p1 = basepos(input[inlen - 3], base);
         auto p2 = basepos(input[inlen - 2], base);

         unsigned char b1 = (p0 << 2) + ((p1 & 48) >> 4);
         unsigned char b2 = ((p1 & 15) << 4) + ((p2 & 60) >> 2);

         decoded.append(1, b1).append(1, b2);
      }
      else if (skip == 2)
      {
         auto p0 = basepos(input[inlen - 4], base);
         auto p1 = basepos(input[inlen - 3], base);

         unsigned char b1 = (p0 << 2) + ((p1 & 48) >> 4);

         decoded.append(1, b1);
      }

      return decoded;
   }
}

std::string base64encode(const std::string &input) noexcept
{
   return base64(true, base64set, input);
}

/* APACHE MODULE IMPLEMENTATION FUNCTIONS */

// Apache Web Server Header Files
#include <httpd.h>
#include <http_config.h>
#include <http_log.h>
#include <apr_atomic.h>
#include <apr_optional.h>
#include <ap_regex.h>

// Linux Header Files
#include <unistd.h>
#include <pthread.h>
#include <strings.h>
#include <ctype.h>
#include <sys/syscall.h>

// C++ implementation functions header file
#include "wt_impl.hpp"
#include "wt_record.hpp"
#include "sha256.hpp"

// Module header file
#include "mod_web_tracking.h"

// from mod_web_tracking.c
extern wt_counter_t *wt_counter;

static std::string to_string(apr_time_t elapsed)
{
   if (elapsed < 1'000L) return format_string("%" APR_TIME_T_FMT " us", elapsed);
   if (elapsed < 1'000'000L) return format_string("%.3f ms", elapsed / 1'000.0);
   return format_string("%.3f s", elapsed / 1'000'000.0);
}

static std::string format_bytes(std::size_t bytes)
{
   if (bytes < 1'024) return std::to_string(bytes);
   if (bytes < 1'048'576) return std::format("{:.3f} KB", bytes / 1'024.0);
   if (bytes < 1'073'741'824) return std::format("{:.3f} MB", bytes / 1'048'576.0);
   return std::format("{:.3f} GB", bytes / 1'073'741'824.0);
}

inline const char *to_char(bool value)
{
   return value ? "true" : "false";
}

APR_DECLARE_OPTIONAL_FN(int, ssl_is_https, (conn_rec *));
static APR_OPTIONAL_FN_TYPE(ssl_is_https) *proxy_is_https = NULL;

// Protocols tracked by the module
static bool is_protocol_supported(const request_rec *r)
{
   return r->proto_num == HTTP_VERSION(1, 1) ||
          r->proto_num == HTTP_VERSION(2, 0);
}

static bool conn_is_https(conn_rec *c, wt_config_t *conf, apr_table_t *headers)
{
   // On HTTP/2 the request runs on a secondary connection: use the master one
   conn_rec *base = c->master ? c->master : c;

   proxy_is_https = APR_RETRIEVE_OPTIONAL_FN(ssl_is_https);
   if (proxy_is_https) return proxy_is_https(base);
   if (conf->ssl_indicator) return !!apr_table_get(headers, conf->ssl_indicator);
   return false;
}

/* External functions, linked correctly but not declared by header files */
extern long syscall(long number, ...);

// Enable log functions for module
#ifdef APLOG_USE_MODULE
APLOG_USE_MODULE(web_tracking);
#endif

struct record_cpp
{
   std::string &data;
   wt_config_t *conf;
};

typedef struct record_s record_t;

struct wt_input_filter_cpp
{
   std::string uuid;
   std::string uri;
   bool trace_uri;
   apr_size_t content_length_i;
   bool query_string;
   apr_time_t start_i;
   apr_time_t elapsed;
   short getline;
   std::string body;
};

struct wt_output_filter_cpp
{
   std::string uuid;
   std::string uri;
   bool trace_uri;
   std::string body;
   apr_time_t start_o;
   apr_time_t elapsed;
   bool is_enabled_output_header;
   bool is_enabled_output_filter;
   bool headers_found;
   bool is_logical_eos; /* True if the final buckect is empty */
};

struct wt_request_config_data 
{
   wt_config_t *conf;
   server_rec *server; 
   std::string host; 
   int log_level; 
   apr_time_t module_overhead_for_current_request;
   bool is_h2;
   std::string uuid;
   std::map<std::string, std::string> removed_headers;
   std::string request_data;
   std::string request_body_data;
   std::string response_body_data;
};

/* Compression Library Header */
#include <zlib-ng.h>

std::string wt_inflate(const std::string &in, int wrap)
{
   // Initialize function variables
   unsigned char out[16'384] { 0 };
   std::string plain{};   

   // Initialize inflate engine
   zng_stream strm;
   strm.zalloc = Z_NULL;
   strm.zfree = Z_NULL;
   strm.opaque = Z_NULL;
   strm.avail_in = 0;
   strm.next_in = Z_NULL;
   strm.avail_out = 0;
   strm.next_out = Z_NULL;

   // Initialize input data
   zng_inflateInit2(&strm, wrap);
   strm.avail_in = in.length();
   strm.next_in = (unsigned char *) const_cast<char *>(in.c_str());

   // Inflate input data
   do
   {
      strm.avail_out = sizeof(out);
      strm.next_out = out;

      int rc = zng_inflate(&strm, Z_NO_FLUSH);
      if (rc != Z_OK && rc != Z_STREAM_END) return {};

      size_t bytes = sizeof(out) - strm.avail_out;
      plain += std::string((char *) out, 0, bytes);

      if (rc == Z_STREAM_END) break;
   } while (strm.avail_out == 0);

   // End inflate engine
   zng_inflateEnd(&strm);

   // Exit
   return plain;
}

// std::set<std::string>
using t_set_table = std::unordered_set<std::string>;
bool value_set_contains(void *set, const char *value);
const char *value_set_starts_with(void *set, const char *value);

// std::set<unsigned int>
using t_iset_table = std::set<unsigned int>;
bool value_iset_contains(void *set, unsigned int value);

int log_headers_cpp(void *rec, const char *key, const char *value)
{
   record_cpp *record = static_cast<record_cpp *>(rec);

   unsigned short is_printable = 1;

   if (record->conf->header_set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(record->conf->header_set);
      for (const std::string &header : *local_set) if (!strcasecmp(key, header.c_str())) return 1;
   }

   if (record->conf->header_value_set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(record->conf->header_value_set);
      for (const std::string &header : *local_set)
      {
         if (!strcasecmp(key, header.c_str()))
         {
            is_printable = 0;
            break;
         }
      }
   }

   std::string header_value { value };

   if (is_printable)
   {
      if (!strcasecmp(key, "Cookie"))
      {
         if (record->conf->exclude_cookie_set)
         {
            for (auto &parameter_re : cookies_re)
            {
               try
               {
                  // remove found cookies
                  std::smatch match;
                  while (std::regex_search(header_value, match, parameter_re)) header_value.erase(match.position(), match.length());
               }

               catch (const std::exception &e)
               {
               }
            }
         }
      }
      else if (!strcasecmp(key, "Set-Cookie"))
      {
         if (record->conf->exclude_cookie_set)
         {
            if (record->conf->exclude_cookie_set)
            {
               for (auto &parameter_re : set_cookies_re)
               {
                  try
                  {
                     // remove found cookies
                     std::smatch match;
                     while (std::regex_search(header_value, match, parameter_re)) header_value.erase(match.position(), match.length());
                  }

                  catch (const std::exception &e)
                  {
                  }
               }
            }
         }
      }

      // append header with value
      record->data.append(format_string("|\"%s: %s\"", key, header_value.c_str()));
   }
   else
   {
      // append only header name
      record->data.append(format_string("|\"%s\"", key));
   }
   
   return 1;
}

int log_headers_for_trace_cpp(void *rec, const char *key, const char *value)
{
   record_cpp *record = static_cast<record_cpp *>(rec);
   record->data.append(format_string("|\"%s: %s\"", key, value));
   return 1;
}

int log_envvars_cpp(void *rec, const char *key, const char *value)
{
   record_cpp *record = static_cast<record_cpp *>(rec);

   if (record->conf->envvar_set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(record->conf->envvar_set);
      for (const std::string &envvar : *local_set)
      {
         if (!strcasecmp(key, envvar.c_str()))
         {
            record->data.append(format_string("|\"ENV: %s=%s\"", key, value));
            return 1;
         }
      }
   }

   return 1;
}

namespace
{
   pid_t process_id;
}

extern "C" void initialize_pid_and_regular_expressions(pid_t pid, const wt_config_t *conf)
{
   // set pid
   process_id = pid;

   // initialization is skipped if tracking is disabled
   if (!conf->disable)
   {
      // cookies
      if (conf->exclude_cookie_set)
      {
         t_set_table *local_set = static_cast<t_set_table *>(conf->exclude_cookie_set);
         for (const std::string &cookie : *local_set)
         {
            try { cookies_re.push_back(std::regex { std::format(cookie_pattern, cookie) }); }
            catch (const std::exception &e) {}
            try { set_cookies_re.push_back(std::regex { std::format(set_cookie_pattern, cookie) }); }
            catch (const std::exception &e) {}
         }
      }
   
      // parameters
      if (conf->exclude_parameter_set)
      {
         t_set_table *local_set = static_cast<t_set_table *>(conf->exclude_parameter_set);
         for (const std::string &parameter : *local_set)
         {
            try { parameters_re.push_back(std::regex { std::format(parameter_pattern, parameter) }); }
            catch (const std::exception &e) {}   
         }
      }
      
      // headers
      if (conf->output_header_set)
      {
         t_set_table *local_set = static_cast<t_set_table *>(conf->output_header_set);
         for (const std::string &header: *local_set)
         {
            try { headers_re.push_back(std::regex { std::format(header_pattern, header), std::regex::icase }); }
            catch (const std::exception &e) {}
         }
      }
   }
}

// thread local storage class specifier variables
thread_local pthread_t thread_id {};
thread_local SHA256 sha256 {};

// sentinel header
constexpr const char *sentinel_header = "x-wt-request-to-be-tracked";

// it is a method that supports a body
bool is_body_supported(std::string_view method)
{
   return (method == "DELETE" || method == "PATCH" || method == "POST" || method == "PUT");
}

// function to deallocate request config data instance
extern "C" apr_status_t request_config_data_cleanup(void *p)
{
   if (!p) return OK;

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(p);
   if (!request_config_data) return OK;
   
   if (!request_config_data->uuid.empty() && APLOG_IS_LEVEL(request_config_data->server, request_config_data->log_level))
   {
      ap_log_error(APLOG_MARK, request_config_data->log_level, 0, request_config_data->server, "request_config_data_cleanup(): [%ld] uuid: %s", 
         thread_id, request_config_data->uuid.c_str());
   }
      
   // release request config data instance
   delete request_config_data;
      
   return OK;
}

// state shared by the helper functions of post_read_request_impl
struct post_read_request_ctx
{
   request_rec *r;
   wt_request_config_data *request_config_data;
   wt_config_t *conf;
   const char *scheme = nullptr;
   const char *remote_ip = nullptr;
   bool trace_uri = false;
   const char *trace_uri_matched = nullptr;
};

// outcome of the filter assessment
struct post_read_request_filters
{
   bool input_filter;
   bool output_filter;
   bool output_header;
   unsigned long cl; // request content length
};

// allocate and register the request config data
static wt_request_config_data *init_request_config_data(request_rec *r)
{
   const char *function_name = "req::init_request_config_data()";

   // allocate a new request config data
   wt_request_config_data *request_config_data = new wt_request_config_data { .server = r->server, .is_h2 = r->proto_num == HTTP_VERSION(2,0) };
   ap_set_module_config(r->request_config, &web_tracking_module, request_config_data);
   apr_pool_cleanup_register(r->pool, request_config_data, request_config_data_cleanup, apr_pool_cleanup_null);

   // get host (thread local variable)
   if (const char *temp = apr_table_get(r->headers_in, "Host"); temp) request_config_data->host = temp;
   if (request_config_data->host.empty()) request_config_data->host = r->hostname ? r->hostname : "-";

   // thread local variable
   request_config_data->log_level = is_debug_enabled(request_config_data->host, r->uri) ? APLOG_INFO : APLOG_DEBUG;

   // the log level is known only at this point, so it is the earliest place for the start log
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return request_config_data;
}

// either get or build an uuid, append it to the request headers and to the request config data
static std::string assign_request_uuid(request_rec *r, wt_config_t *conf, wt_request_config_data *request_config_data)
{
   const char *function_name = "req::assign_request_uuid()";

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] get or build uuid", function_name, thread_id);
   std::string uuid_temp;
   if (const char *uuid = apr_table_get(r->headers_in, conf->uuid_header);
       !uuid)
   {
      // Make new uuid
      const auto count = std::chrono::high_resolution_clock::now().time_since_epoch().count();
      std::string unique_value = std::format("{}.{}.{}.{}", conf->hostname, process_id, thread_id, count);
      uuid_temp.assign(sha256.hash(unique_value)).append(1, '0');

      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] uuid (new) = %s", function_name, thread_id, uuid_temp.c_str());
   }
   else
   {
      // uuid already exists (correlated request)
      uuid_temp.assign(uuid);
      auto &back = uuid_temp.back();
      if (back == '9') back = 'A';
      else if (back == 'Z') back = 'a';
      else if (back == 'z') back = '1';
      else back += 1;

      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] uuid (from request) = %s", function_name, thread_id, uuid_temp.c_str());
   }

   // append uuid to the request headers
   apr_table_set(r->headers_in, conf->uuid_header, uuid_temp.c_str());

   // add uuid to request config state
   request_config_data->uuid = uuid_temp;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return uuid_temp;
}

// get the remote ip, honoring the proxy management when enabled
static const char *resolve_remote_ip(request_rec *r, wt_config_t *conf, wt_request_config_data *request_config_data)
{
   const char *function_name = "req::resolve_remote_ip()";

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   const char *remote_ip = r->useragent_ip;
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] remote_ip = %s", function_name, thread_id, remote_ip);
   if (conf->proxy)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] proxy management enabled", function_name, thread_id);
      
      const char *clientip = apr_table_get(r->headers_in, conf->clientip_header ? conf->clientip_header : "X-Forwarded-For");
      if (clientip)
      {
         if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] %s = %s", function_name, thread_id, conf->clientip_header ? conf->clientip_header : "X-Forwarded-For", clientip);
         remote_ip = clientip;
      }
      else
      {
         if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] %s header is not present though the proxy management is enabled", function_name, thread_id, 
            conf->clientip_header ? conf->clientip_header : "X-Forwarded-For");
      }
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return remote_ip;
}

// true if the request has to be skipped because of a disabling header or an excluded method
static bool is_disabled_by_request(const post_read_request_ctx &ctx)
{
   const char *function_name = "req::is_disabled_by_request()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // check whether we got a disabling header
   if (conf->header_off_set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(conf->header_off_set);
      for (const std::string &header: *local_set)
      {
         if (apr_table_get(r->headers_in, header.c_str()))
         {
            if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
            {
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] found %s disabling header", function_name, thread_id, header.c_str());
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
            }
            
            return true;
         }
      }
   }

   // check wehther the request method is to be excluded
   if (conf->exclude_method_set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(conf->exclude_method_set);
      for (const std::string &method: *local_set)
      {
         if (!strcasecmp(r->method, method.c_str()))
         {
            if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
            {
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] request method %s has to be excluded", function_name, thread_id, r->method);
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
            }
            
            return true;
         }
      }
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

   return false;
}

// true if the request does not match any url pattern, host or uri to be tracked
static bool is_not_tracked(const post_read_request_ctx &ctx)
{
   const char *function_name = "req::is_not_tracked()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // get full url
   std::string full_url = std::format("{}://{}{}", ctx.scheme, request_config_data->host, r->uri); 
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] full_url = %s", function_name, thread_id, full_url.c_str());
      
   // check whether we got an URL pattern to be tracked
   if (const char *url_matched = search_regex_table(full_url.c_str(), conf->url_pattern_table))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched url pattern = %s", function_name, thread_id, url_matched);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));
      }

      apr_table_setn(r->notes, "wt_tracking_type", "URL PATTERN");
      return false;
   }

   // check whether we got an exact host to be tracked
   if (value_set_contains(conf->exact_host_set, request_config_data->host.c_str()))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exact host = %s", function_name, thread_id, request_config_data->host.c_str());
   }
   // check whether we got an host to be tracked
   else if (const char *host_matched = search_regex_table(request_config_data->host.c_str(), conf->host_table);
      host_matched)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched host = %s", function_name, thread_id, host_matched);
   }
   else
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] neither exact host nor regex host is matched against the host request header", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   // check whether we got an exact uri to be tracked
   if (value_set_contains(conf->exact_uri_set, r->uri))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exact uri = %s", function_name, thread_id, r->uri);

      apr_table_setn(r->notes, "wt_tracking_type", "URI EXACT");
   }
   // check whether we got a starts with uri to be tracked
   else if (const char *uri_starts_with = value_set_starts_with(conf->starts_with_uri_set, r->uri);
      uri_starts_with)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched starts with uri = %s", function_name, thread_id, uri_starts_with);

      apr_table_setn(r->notes, "wt_tracking_type", "URI START");
   }
   // check whether we got a regex uri to be tracked
   else if (const char *uri_matched = search_regex_table(r->uri, conf->uri_table);
      uri_matched)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched regex uri = %s", function_name, thread_id, uri_matched);

      apr_table_setn(r->notes, "wt_tracking_type", "URI PATTERN");
   }
   else
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] neither exact uri nor starts with uri nor regex uri is matched against the current uri", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

   return false;
}

// true if the request matches any exclusion (uri, scheme or remote ip)
static bool is_excluded(const post_read_request_ctx &ctx)
{
   const char *function_name = "req::is_excluded()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;
   const char *scheme = ctx.scheme;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // check whether we got an exact uri to be excluded
   if (value_set_contains(conf->exclude_exact_uri_set, r->uri))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exact exclude uri = %s", function_name, thread_id, r->uri);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   // check whether we got a starts with uri to be excluded
   if (const char *exclude_uri_starts_with_matched = value_set_starts_with(conf->exclude_starts_with_uri_set, r->uri);
      exclude_uri_starts_with_matched)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched starts with exclude uri = %s", function_name, thread_id, exclude_uri_starts_with_matched);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   // check whether we got an uri to be excluded
   if (const char *exclude_uri_matched = search_regex_table(r->uri, conf->exclude_uri_table);
      exclude_uri_matched)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exclude uri = %s", function_name, thread_id, exclude_uri_matched);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   // check whether we got a disabled https scheme
   if (conf->https == 0 && std::strcmp(scheme, "https") == 0)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] https scheme is disabled", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   // check whether we got a disabled http scheme
   if (conf->http == 0 && std::strcmp(scheme, "http") == 0)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] http scheme is disabled", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   // check whether we got a remote ip to be excluded
   if (const char *exclude_ip_matched = search_regex_table(ctx.remote_ip, conf->exclude_ip_table);
      exclude_ip_matched)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exclude ip = %s", function_name, thread_id, exclude_ip_matched);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

   return false;
}

// build the request access record part, save it to the request config data and update the counters
static void build_and_store_request_record(const post_read_request_ctx &ctx)
{
   const char *function_name = "req::build_and_store_request_record()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;
   const char *scheme = ctx.scheme;
   const char *remote_ip = ctx.remote_ip;
   const bool trace_uri = ctx.trace_uri;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // start building request access record part
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start building request access record part", function_name, thread_id);

   // timestamp
   std::chrono::sys_time<std::chrono::milliseconds> now { std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()) };
   std::string timestamp = std::format("{0:%Y-%m-%d %H:%M:%S %Z}", std::chrono::zoned_time(std::chrono::current_zone(), now));
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] timestamp = %s", function_name, thread_id, timestamp.c_str());

   // Initialize request data
   std::string request_data = format_string("\"**REQUEST**\"|\"%s\"|\"%s\"|\"%s\"|\"%s\"|\"%s://%s%s",
                                            timestamp.c_str(), remote_ip, r->protocol, r->method,
                                            scheme, request_config_data->host.c_str(), r->uri);

   if (r->args) request_data.append(format_string("?%s\"", r->args));
   else request_data.append(1, '\"');

   // auxiliary object
   record_cpp record { request_data, conf };

   // add headers
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] print request headers ...", function_name, thread_id);
   request_data.append("|\"HEADERS\"");
   if (!trace_uri) apr_table_do(log_headers_cpp, &record, r->headers_in, NULL);
   else apr_table_do(log_headers_for_trace_cpp, &record, r->headers_in, NULL);

   // print out cookies
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      const char *cookies = apr_table_get(r->headers_in, "cookie");
      if (cookies) ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] cookie = %s", function_name, thread_id, cookies);
   }

   // add environment variable if enabled
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] print environment variables ...", function_name, thread_id);
   if (conf->envvar_set) apr_table_do(log_envvars_cpp, &record, r->subprocess_env, NULL);
   
   // inject header sentinel header
   apr_table_setn(r->headers_in, sentinel_header, "true");

   // print out request data
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] **** START END OF REQUEST ****", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] length: %lu - request_data: %s",
                    function_name, thread_id, request_data.length(), request_data.c_str());
   }

   // save request data to request config data
   request_config_data->request_data = request_data;

   // increment counter
   apr_atomic_inc32(&conf->requests);
   if (wt_counter) apr_atomic_inc32(&wt_counter->requests);   

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] data length = %lu",
                   function_name, thread_id, request_data.length());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] **** FINISH END OF REQUEST ****", function_name, thread_id);
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
}

// assess whether there is the need to enable any filter
static post_read_request_filters plan_filters(const post_read_request_ctx &ctx)
{
   const char *function_name = "req::plan_filters()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;
   const bool trace_uri = ctx.trace_uri;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   bool input_filter = is_body_supported(r->method) && (trace_uri || conf->request_body_type != e_never); 
   bool output_filter = trace_uri || conf->response_body_type != e_never;
   bool output_header = trace_uri || !!conf->output_header_set;

   // print filter values out before checks
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] before exclude body uri and content length checks", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] input_filter = %s", function_name, thread_id, to_char(input_filter));
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] output_filter = %s", function_name, thread_id, to_char(output_filter));
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] output_header = %s", function_name, thread_id, to_char(output_header));
   }

   // get content length
   const char *content_length = apr_table_get(r->headers_in, "Content-Length");
   if (!content_length) content_length = "0";
   unsigned long cl = std::stoul(content_length);
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Content-Length = %s", function_name, thread_id, content_length);

   if (!trace_uri)
   {
      // check whether we got an uri with excluded body
      if (const char *exclude_uri_body_matched = search_regex_table(r->uri, conf->exclude_uri_body_table))
      {
         input_filter = output_filter = false;

         if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exclude uri body = %s", function_name, thread_id, exclude_uri_body_matched);
      }

      // is input filter enabled?
      if (input_filter)
      {
         // check whether we got an uri with excluded request body
         if (const char *exclude_uri_request_body_matched = search_regex_table(r->uri, conf->exclude_uri_request_body_table))
         {
            input_filter = false;

            if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exclude uri request body = %s", function_name, thread_id, exclude_uri_request_body_matched);
         }
         else
         {
            // retrieve request body content length
            unsigned long clinmb = cl / 1'048'576L;
            if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] content length in MB = %lu", function_name, thread_id, clinmb);

            // check whether the body length exceeds the body limit
            if (clinmb > conf->body_limit)
            {
               input_filter = false;

               if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
                  ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] the content-length is greater than the body limit", function_name, thread_id);
            }
         }
      }

      // is output filter enabled?
      if (output_filter)
      {
         // check whether we got an uri with excluded response body
         if (const char *exclude_uri_response_body_matched = search_regex_table(r->uri, conf->exclude_uri_response_body_table))
         {
            output_filter = false;

            if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched exclude uri response body = %s", function_name, thread_id, exclude_uri_response_body_matched);
         }
      }
   }

   // print filter values out after basic checks
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] after exclude body uri and content length checks", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] input_filter = %s", function_name, thread_id, to_char(input_filter));
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] output_filter = %s", function_name, thread_id, to_char(output_filter));
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] output_header = %s", function_name, thread_id, to_char(output_header));
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return { input_filter, output_filter, output_header, cl };
}

// add the web_tracking_output_filter filter
static void install_output_filter(const post_read_request_ctx &ctx, const std::string &uuid, const post_read_request_filters &filters)
{
   const char *function_name = "req::install_output_filter()";

   request_rec *r = ctx.r;
   wt_request_config_data *request_config_data = ctx.request_config_data;
   const bool output_filter = filters.output_filter;
   const bool output_header = filters.output_header;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] prepare output filter data", function_name, thread_id);

   wt_output_filter_cpp *output_filter_ctx = new wt_output_filter_cpp;
   output_filter_ctx->uuid.assign(uuid);
   output_filter_ctx->uri.assign(r->uri);
   output_filter_ctx->trace_uri = ctx.trace_uri;
   output_filter_ctx->start_o = 0;
   output_filter_ctx->elapsed = 0;
   output_filter_ctx->is_enabled_output_header = output_header;
   output_filter_ctx->is_enabled_output_filter = output_filter;
   output_filter_ctx->headers_found = request_config_data->is_h2;
   output_filter_ctx->is_logical_eos = false;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      if (output_filter)
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] add web_tracking_output_filter filter to read the response body", function_name, thread_id);
      if (output_header)
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] add web_tracking_output_filter filter to remove output headers", function_name, thread_id);
      if (request_config_data->is_h2 && output_header)
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] add web_tracking_remove_headers_filter filter to remove output headers", function_name, thread_id);
   }

   ap_filter_t *remove_filter = nullptr;
   if (request_config_data->is_h2 && output_header) remove_filter = ap_add_output_filter("web_tracking_remove_headers_filter", nullptr, r, r->connection);
   ap_filter_t *filter = ap_add_output_filter("web_tracking_output_filter", output_filter_ctx, r, r->connection);

   // print out all request input filters
   bool found_h2_c_response_out = false;
   ap_filter_t *last_before_h2 = nullptr;
   ap_filter_t *h2_c_response_out = nullptr;
   ap_filter_t *last_before_remove_filter = nullptr;
   for (ap_filter_t *f = r->output_filters; f; f = f->next) 
   {
      if (f->frec->ftype != filter->frec->ftype && (!remove_filter || f->frec->ftype != remove_filter->frec->ftype)) continue;

      if (remove_filter)
      {
         if (!found_h2_c_response_out && strstr(f->frec->name, "h2_c2_response_out") != f->frec->name) last_before_h2 = f;
         else if (!found_h2_c_response_out && strstr(f->frec->name, "h2_c2_response_out") == f->frec->name) { h2_c_response_out = f; found_h2_c_response_out = true; }
         if (f->next && f->next == remove_filter) last_before_remove_filter = f;
      }

      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, 
            "%s: [%ld] REQUEST OUTPUT FILTER r = %pp name = %s type = %d ctx = %s", 
            function_name, thread_id, r, f->frec->name, f->frec->ftype, (f->ctx ? "true" : "false"));
   }

   if (remove_filter && last_before_h2 && h2_c_response_out && last_before_remove_filter)
   {
      last_before_h2->next = remove_filter;
      ap_filter_t *next = remove_filter->next;
      remove_filter->next = h2_c_response_out;
      last_before_remove_filter->next = next;

      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         for (ap_filter_t *f = r->output_filters; f; f = f->next) 
         {
            if (f->frec->ftype != AP_FTYPE_PROTOCOL) continue;
            
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, 
               "%s: [%ld] MOVED - REQUEST OUTPUT FILTER r = %pp name = %s type = %d ctx = %s", 
               function_name, thread_id, r, f->frec->name, f->frec->ftype, (f->ctx ? "true" : "false"));
         }
      }
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
}

// true if the web_tracking_input_filter filter has to be added (the reason is logged)
static bool should_add_input_filter(const post_read_request_ctx &ctx, const wt_input_filter_cpp &input_filter_ctx, const char *content_type, unsigned long cl)
{
   const char *function_name = "req::should_add_input_filter()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   if (ctx.trace_uri)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] forced input filter cause at least a trace uri matched (%s) (no content type)", function_name, thread_id, ctx.trace_uri_matched);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   if (conf->request_body_type == e_always)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] request body type is always", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   const char *transfer_encoding = apr_table_get(r->headers_in, "Transfer-Encoding");
   if (!transfer_encoding) transfer_encoding = "-";

   if (cl == 0 && !std::strstr(transfer_encoding, "chunked"))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Content-Length = 0 and no Transfer-Encoding = chunked is present, forced input_filter to false", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));
      }

      return false;
   }

   if (input_filter_ctx.query_string)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] query string enabled (POST + application/x-www-form-urlencoded)", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   if (!std::strcmp(content_type, "-"))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] content type header not found, forced input_filter to false", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));
      }

      return false;
   }

   if (const char *ct_matched = search_regex_table(content_type, conf->content_table);
      ct_matched)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched Content-Type = %s", function_name, thread_id, ct_matched);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] not matched any configured content types, forced input_filter to false", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));
   }

   return false;
}

// add the web_tracking_input_filter filter when needed
static void install_input_filter(const post_read_request_ctx &ctx, const std::string &uuid, unsigned long cl)
{
   const char *function_name = "req::install_input_filter()";

   request_rec *r = ctx.r;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] prepare input filter data", function_name, thread_id);

   // get content type
   const char *content_type = apr_table_get(r->headers_in, "Content-Type");
   if (!content_type) content_type = "-";
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Content-Type = %s", function_name, thread_id, content_type);

   // data
   wt_input_filter_cpp *input_filter_ctx = new wt_input_filter_cpp;
   input_filter_ctx->uuid.assign(uuid);
   input_filter_ctx->uri.assign(r->uri);
   input_filter_ctx->trace_uri = ctx.trace_uri;
   input_filter_ctx->content_length_i = cl;
   input_filter_ctx->query_string = std::string_view(content_type).starts_with("application/x-www-form-urlencoded") && std::strcmp(r->method, "POST") == 0;
   input_filter_ctx->start_i = 0;
   input_filter_ctx->elapsed = 0;
   input_filter_ctx->getline = 0;

   if (should_add_input_filter(ctx, *input_filter_ctx, content_type, cl))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] add web_tracking_input_filter filter to read the request body", function_name, thread_id);

      if (cl > 0) input_filter_ctx->body.reserve(cl);
      ap_filter_t *input_filter = ap_add_input_filter("web_tracking_input_filter", input_filter_ctx, r, r->connection);

      // print out all request input filters
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         for (ap_filter_t *f = r->input_filters; f; f = f->next) 
         {
            if (f->frec->ftype != input_filter->frec->ftype) continue;
   
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, 
               "%s: [%ld] REQUEST INPUT FILTER r = %pp name = %s type = %d ctx = %s", 
               function_name, thread_id, r, f->frec->name, f->frec->ftype, (f->ctx ? "true" : "false"));
         }
      }
   }
   else
   {
      // free memory if input filter is not added
      delete input_filter_ctx;
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
}

extern "C" apr_status_t post_read_request_impl(request_rec *r)
try 
{
   const char *function_name = "req::post_read_request_impl()";

   // thread local variable
   thread_id = syscall(SYS_gettid);

   // allocate a new request config data (the log level is known only after this call, so it is the earliest place for the start log)
   wt_request_config_data *request_config_data = init_request_config_data(r);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Method = %s", function_name, thread_id, r->method);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Host = %s", function_name, thread_id, request_config_data->host.c_str());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] URI = %s", function_name, thread_id, r->uri);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Protocol = %s", function_name, thread_id, r->protocol);
   }

   // start timestamp
   apr_time_t start = apr_time_now();

   // internal redirect?
   if (r->prev)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d)", function_name, thread_id, DECLINED);
      return DECLINED;
   }

   // wrong protocol for web tracking
   if (!is_protocol_supported(r))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed{to_string(apr_time_now() - start)};
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] wrong protocol for web tracking", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   // retrieve configuration object
   wt_config_t *conf = static_cast<wt_config_t *>(ap_get_module_config(r->server->module_config, &web_tracking_module));

   // exist any conf?
   if (!conf)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed{to_string(apr_time_now() - start)};
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] the web tracking has not any conf (how is it possible?)", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   // update request_config_data
   request_config_data->conf = conf;

   // either get or build an uuid
   const std::string uuid = assign_request_uuid(r, conf, request_config_data);

   // increment counter
   apr_atomic_inc32(&conf->total_requests);
   if (wt_counter) apr_atomic_inc32(&wt_counter->total_requests);   

   // is disabled?
   if (conf->disable)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed{to_string(apr_time_now() - start)};
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] the web tracking is disabled overall", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   if (!conf->log_enabled)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed{to_string(apr_time_now() - start)};
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] useless to do anything since there isn't any configured record file", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   // shared state for the helper functions
   post_read_request_ctx ctx { .r = r, .request_config_data = request_config_data, .conf = conf };

   // get scheme
   ctx.scheme = conn_is_https(r->connection, conf, r->headers_in) ? "https" : "http";
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] scheme = %s", function_name, thread_id, ctx.scheme);

   // get remote ip
   ctx.remote_ip = resolve_remote_ip(r, conf, request_config_data);

   // trace enabled for request uri?
   ctx.trace_uri_matched = search_regex_table(r->uri, conf->trace_uri_table);
   if (ctx.trace_uri_matched)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched trace uri = %s", function_name, thread_id, ctx.trace_uri_matched);
      ctx.trace_uri = true;
      apr_table_setn(r->notes, "wt_tracking_type", "TRACE");
   }

   // a trace uri is always tracked, otherwise apply the tracking and exclusion rules
   if (!ctx.trace_uri && (is_disabled_by_request(ctx) || is_not_tracked(ctx) || is_excluded(ctx)))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed{to_string(apr_time_now() - start)};
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   // build and store the request access record part
   build_and_store_request_record(ctx);

   // assess whether there is the need to enable any filter and prepare either one or both
   const post_read_request_filters filters = plan_filters(ctx);

   if (filters.output_filter || filters.output_header) install_output_filter(ctx, uuid, filters);
   if (filters.input_filter) install_input_filter(ctx, uuid, filters.cl);

   auto elapsed = apr_time_now() - start;
   request_config_data->module_overhead_for_current_request = elapsed;

   // Exit
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      std::string elapsed_s { to_string(elapsed) };
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed_s.c_str());
   }

   return OK;
}

catch (const std::exception &err)
{
   const char *function_name = "req::post_read_request_impl()";

   if (const char *data = apr_table_get(r->notes, "request_data");
       data)
   {
      apr_table_unset(r->notes, "request_data");
      delete[] data;
   }

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(r->request_config, &web_tracking_module));
   if (request_config_data && APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] caught unexpected exception (cause: %s)", function_name, thread_id, err.what());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d)", function_name, thread_id, DECLINED);
   }

   return DECLINED;
}

// state shared by the helper functions of log_transaction_impl
struct log_transaction_ctx
{
   request_rec *r;
   wt_request_config_data *request_config_data;
   wt_config_t *conf;
   apr_time_t start;
};

// response part of the record
struct log_transaction_response
{
   std::string data;    // response part of the record
   std::string elapsed; // elapsed time between the request and the response, as text
};

// retrieve the uuid of the tracked request, nullptr if the response must not be recorded
static const char *retrieve_tracked_uuid(const log_transaction_ctx &ctx)
{
   const char *function_name = "res::retrieve_tracked_uuid()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // get sentinel header
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] retrieve sentinel header", function_name, thread_id);

   if (!apr_table_get(r->headers_in, sentinel_header))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] sentinel header is missing, so the web tracking is disabled for this request", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
      }

      return nullptr;
   }

   // get uuid
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] retrieve uuid", function_name, thread_id);

   const char *uuid = apr_table_get(r->headers_in, conf->uuid_header);
   if (!uuid)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] uuid is missing, so something wrong happened for this request", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
      }

      return nullptr;
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] uuid = %s", function_name, thread_id, uuid);

   if (request_config_data->uuid != uuid)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] uuid is different from what was expected, so something wrong happened for this request", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
      }

      return nullptr;
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return uuid;
}

// build the response part of the record (status, elapsed time, headers and environment variables)
static log_transaction_response build_response_part(const log_transaction_ctx &ctx)
{
   const char *function_name = "res::build_response_part()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // Initialize response data
   log_transaction_response response;
   response.data = "\"**RESPONSE**\"|";

   // status code and elapsed time
   response.elapsed = to_string(ctx.start - r->request_time);
   response.data.append(format_string("\"%d\"|\"%d\"|\"%s\"", r->status, ctx.start - r->request_time, response.elapsed.c_str()));
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] elapsed time = %s", function_name, thread_id, response.elapsed.c_str());

   // complete response prefix
   response.data.append(format_string("|\"%ld\"|\"%ld\"|\"HEADERS\"", r->read_length, r->bytes_sent));

   // auxiliary object
   record_cpp record { response.data, conf };

   // add response headers
   if (const char *trace_uri_matched = search_regex_table(r->uri, conf->trace_uri_table);
       !trace_uri_matched)
   {
      apr_table_do(log_headers_cpp, &record, r->headers_out, NULL);
      apr_table_do(log_headers_cpp, &record, r->err_headers_out, NULL);
      for (auto &[name, value] : request_config_data->removed_headers) log_headers_cpp(&record, name.c_str(), value.c_str());
   }
   else
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] matched Trace URI = %s", function_name, thread_id, trace_uri_matched);
      apr_table_do(log_headers_for_trace_cpp, &record, r->headers_out, NULL);
      apr_table_do(log_headers_for_trace_cpp, &record, r->err_headers_out, NULL);
      for (auto &[name, value] : request_config_data->removed_headers) log_headers_for_trace_cpp(&record, name.c_str(), value.c_str());
   }

   // print out cookies
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      const char *cookies = apr_table_get(r->headers_out, "set-cookie");
      if (cookies) ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] set-cookie = %s", function_name, thread_id, cookies);
      cookies = apr_table_get(r->err_headers_out, "set-cookie");
      if (cookies) ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] set-cookie = %s", function_name, thread_id, cookies);
   }

   // add environment variable if enabled
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] print environment variables ...", function_name, thread_id);
   if (conf->envvar_set) apr_table_do(log_envvars_cpp, &record, r->subprocess_env, NULL);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] **** START END OF RESPONSE ****", function_name, thread_id);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return response;
}

// retrieve the application id (from the response header, then from the directives, then "N/A")
static const char *resolve_appid(const log_transaction_ctx &ctx)
{
   const char *function_name = "res::resolve_appid()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // retrieve appid
   const char *appid = nullptr;
   
   if (conf->appid_header)
   {
      appid = apr_table_get(r->headers_out, conf->appid_header);
   }
   
   if (!appid)
   {
      // retrieve appid from directives
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] retrieve application id from directives", function_name, thread_id);

      if (uri_table_t *t = search_uri_table(conf->appid_table, request_config_data->host.c_str(), r->uri); t) appid = t->value;
   }

   // still nothing?
   if (!appid) appid = "N/A";

   // print out appid
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] appid = [%s]", function_name, thread_id, appid);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return appid;
}

// build the whole record: timestamp, uuid, appid, request, request body, response and response body
static std::string build_record_data(const log_transaction_ctx &ctx, const char *uuid, const char *appid, const std::string &response_data, bool has_request_body, bool has_response_body)
{
   const char *function_name = "res::build_record_data()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;
   const std::string &request_data = request_config_data->request_data;
   const std::string &request_body_data = request_config_data->request_body_data;
   const std::string &response_body_data = request_config_data->response_body_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] write final record appending all parts", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] request_data length = %lu", function_name, thread_id, request_data.length());
      if (has_request_body)
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] request_body_data length = %lu",
                      function_name, thread_id, request_body_data.length());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] response_data length = %lu", function_name, thread_id, response_data.length());
      if (has_response_body)
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] response_body_data length = %lu",
                      function_name, thread_id, response_body_data.length());
   }

   // create record prefix with uuid and appid
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] uuid = %s, appid = %s", function_name, thread_id, uuid, appid);

   // create record data

   // timestamp, uuid, appid and request
   std::chrono::sys_time<std::chrono::milliseconds> now{std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())};
   std::string timestamp = std::format("{0:%Y-%m-%d %H:%M:%S %Z}", std::chrono::zoned_time(std::chrono::current_zone(), now));
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] timestamp = %s", function_name, thread_id, timestamp.c_str());

   std::string record_data = format_string("\"%s\"|\"%s\"|\"%s\"|\"%s\"|%s", timestamp.c_str(), conf->hostname, uuid, appid, request_data.c_str());

   // request body
   if (has_request_body) record_data.append(1, '|').append(request_body_data);

   // response
   record_data.append(1, '|').append(response_data);

   // response body
   if (has_response_body) record_data.append(1, '|').append(response_body_data);

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] record_data length = %lu", function_name, thread_id, record_data.length());

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);

   return record_data;
}

// true if the response status code disables the tracking
static bool is_excluded_by_status_code(const log_transaction_ctx &ctx)
{
   const char *function_name = "res::is_excluded_by_status_code()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // Check if the status code disables tracking
   if (conf->exclude_status_code_set && value_iset_contains(conf->exclude_status_code_set, r->status))
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] status code %d disables tracking", function_name, thread_id, r->status);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
      }

      return true;
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

   return false;
}

// true if any response header disables the tracking
static bool is_excluded_by_response_header(const log_transaction_ctx &ctx)
{
   const char *function_name = "res::is_excluded_by_response_header()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // Check if there is any response header to disable tracking
   for (header_table_t *table = conf->exclude_response_header_table; table; table = table->next)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] header name: %s, pattern: %s", function_name, thread_id, table->name, table->pattern);
      
      if (const char *value = apr_table_get(r->headers_out, table->name);
         value)
      {
         if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] found output header name: %s, value: %s", function_name, thread_id, table->name, value);
         
         ap_regmatch_t rmatch;
         int match = ap_regexec(table->regex, value, 1, &rmatch, 0);
         if (match != AP_REG_NOMATCH)
         {
            if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
            {
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] positive match pattern: %s, value: %s", function_name, thread_id, table->pattern, value);
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));
            }

            return true;
         }
         else
         {
            if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] negative match pattern: %s, value: %s", function_name, thread_id, table->pattern, value);
         }
      }
      else
      {
         if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] not found output header name: %s", function_name, thread_id, table->name);
      }
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

   return false;
}

// undo the counters of a request whose tracking has been disabled by the response
static void rollback_counters(const log_transaction_ctx &ctx, bool has_request_body, bool has_response_body)
{
   const char *function_name = "res::rollback_counters()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // decrement counters
   apr_atomic_dec32(&conf->requests);
   if (has_request_body) apr_atomic_dec32(&conf->request_bodies);
   if (has_response_body) apr_atomic_dec32(&conf->response_bodies);

   // NOTE: conf->responses is incremented (not decremented) here, while wt_counter->responses is decremented.
   // This behavior comes from the original code and has been preserved: it is to be reviewed.
   apr_atomic_inc32(&conf->responses);
   
   if (wt_counter)
   {
      apr_atomic_dec32(&wt_counter->requests);
      if (has_request_body) apr_atomic_dec32(&wt_counter->request_bodies);
      if (has_response_body) apr_atomic_dec32(&wt_counter->response_bodies);
      apr_atomic_dec32(&wt_counter->responses);
   }

   if (const char *ce = apr_table_get(r->headers_out, "Content-Encoding");
       ce && (!std::strcmp(ce, "deflate") || !std::strcmp(ce, "gzip")))
   {
      apr_atomic_dec32(&conf->response_with_compressed_bodies);
      if (wt_counter) apr_atomic_dec32(&wt_counter->response_with_compressed_bodies);
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
}

// write the record to the file and log the outcome (metrics and alerts)
static void write_record_and_metrics(const log_transaction_ctx &ctx, const char *uuid, const char *appid, const std::string &record_data, const std::string &elapsed, bool has_request_body, bool has_response_body)
{
   const char *function_name = "res::write_record_and_metrics()";

   request_rec *r = ctx.r;
   wt_config_t *conf = ctx.conf;
   wt_request_config_data *request_config_data = ctx.request_config_data;

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);

   // lock types
   auto apr_anylock_none = apr_anylock_t::apr_anylock_none;               /* None */
   auto apr_anylock_procmutex = apr_anylock_t::apr_anylock_procmutex;     /* Process-based */
   auto apr_anylock_threadmutex = apr_anylock_t::apr_anylock_threadmutex; /* Thread-based */
   auto apr_anylock_readlock = apr_anylock_t::apr_anylock_readlock;       /* Read lock */
   auto apr_anylock_writelock = apr_anylock_t::apr_anylock_writelock;     /* Write lock */

   // timestamp
   auto write_start = apr_time_now();

   // write to file
   if (apr_status_t rtl = APR_ANYLOCK_LOCK(&conf->record_thread_mutex); 
       rtl == APR_SUCCESS)
   {
      // write record log data and cacth the error if it is thrown
      bool is_write_ok = true;
      std::string error_message;
      try 
      {
         wt_record_write(record_data);
      }

      catch (const std::ios_base::failure& fail)
      {
         is_write_ok = false;
         error_message.assign(fail.what());
      }

      // current file name
      const char *current_file = wt_record_current_name();
      if (!current_file) current_file = "-";

      // release all locks
      APR_ANYLOCK_UNLOCK(&conf->record_thread_mutex);

      // read tracking type
      const char *tracking_type = apr_table_get(r->notes, "wt_tracking_type");
      if (!tracking_type) tracking_type = "-";
      apr_table_unset(r->notes, "wt_tracking_type");

      // timestamp
      auto write_end = apr_time_now();
      request_config_data->module_overhead_for_current_request += write_end - ctx.start;

      // print out record log data outcome
      if (is_write_ok)
      {
         if (APLOG_IS_LEVEL(r->server, APLOG_INFO))
         {
            std::string elapsed_t { to_string(request_config_data->module_overhead_for_current_request) };
            std::string elapsed_w { to_string(write_end - write_start) };
            ap_log_error(APLOG_MARK, APLOG_INFO, 0, r->server, "[WT-METRICS: %s | %s | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s]", 
                                                               uuid, appid, r->uri, tracking_type, r->status, elapsed.c_str(), elapsed_t.c_str(), 
                                                               (has_request_body ? "REQUEST" : "NO"), (has_response_body ? "RESPONSE" : "NO"), 
                                                               format_bytes(record_data.length()).c_str(), elapsed_w.c_str(), current_file);
         }
         
         if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] successfully written %lu chars", function_name, thread_id, record_data.length());
      }
      else
      {
         if (APLOG_IS_LEVEL(r->server, APLOG_INFO))
         {
            std::string elapsed_t { to_string(request_config_data->module_overhead_for_current_request) };
            std::string elapsed_w { to_string(write_end - write_start) };
            ap_log_error(APLOG_MARK, APLOG_INFO, 0, r->server, "[WT-METRICS: %s | %s | %s | %s | %d | %s | %s | %s | %s | KO (%s) | %s | %s]", 
                                                               uuid, appid, r->uri, tracking_type, r->status, elapsed.c_str(), elapsed_t.c_str(), 
                                                               (has_request_body ? "REQUEST" : "NO"), (has_response_body ? "RESPONSE" : "NO"), 
                                                               error_message.c_str(), elapsed_w.c_str(), current_file);
         }

         if (APLOG_IS_LEVEL(r->server, APLOG_ALERT))
            ap_log_error(APLOG_MARK, APLOG_ALERT, 0, r->server, "ALERT: failed to write to log file record: name = %s, uuid = %s, bytes to write = %ld, error = %s", 
               current_file, uuid, record_data.length(), error_message.c_str());
      }
   }
   else
   {
      if (APLOG_IS_LEVEL(r->server, APLOG_ALERT))
         ap_log_error(APLOG_MARK, APLOG_ALERT, rtl, r->server, "ALERT: Record with uuid = %s failed to acquire a cross-thread lock", uuid);
   }

   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end", function_name, thread_id);
}

extern "C" apr_status_t log_transaction_impl(request_rec *r)
try 
{
   const char *function_name = "res::log_transaction_impl()";

   // retrieve request config data
   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(r->request_config, &web_tracking_module));
   if (!request_config_data)
   {
      // response without a tracked request is a weird case!
      // (nothing can be logged here: the log level is stored in the request config data)
      return OK;
   }

   // the log level is known only after retrieving the request config data, so it is the earliest place for the start log
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Method = %s", function_name, thread_id, r->method);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Host = %s", function_name, thread_id, request_config_data->host.c_str());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] URI = %s", function_name, thread_id, r->uri);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] Protocol = %s", function_name, thread_id, r->protocol);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] status = %d", function_name, thread_id, r->status);
      if (r->status_line) ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] status line = %s", function_name, thread_id, r->status_line);
   }

   // start timestamp
   apr_time_t start = apr_time_now();

   // retrieve configuration object
   wt_config_t *conf = static_cast<wt_config_t *>(ap_get_module_config(r->server->module_config, &web_tracking_module));

   // internal redirect?
   if (r->prev)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d)", function_name, thread_id, DECLINED);

      return DECLINED;
   }

   // exist any conf?
   if (!conf)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed { to_string(apr_time_now() - start) };
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] the web tracking has not any conf (how is it possible?)", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   if (!conf->log_enabled)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed { to_string(apr_time_now() - start) };
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] useless to do anything since there isn't any configured record file", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   // shared state for the helper functions
   log_transaction_ctx ctx { .r = r, .request_config_data = request_config_data, .conf = conf, .start = start };

   // get the uuid of the tracked request
   const char *uuid = retrieve_tracked_uuid(ctx);
   if (!uuid)
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      {
         std::string elapsed { to_string(apr_time_now() - start) };
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
      }

      return OK;
   }

   // build the response part of the record
   const log_transaction_response response = build_response_part(ctx);

   // retrieve appid
   const char *appid = resolve_appid(ctx);

   // print out response data
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] length: %lu - response_data: %s",
                    function_name, thread_id, response.data.length(), response.data.c_str());
   }

   // increment counter
   apr_atomic_inc32(&conf->responses);
   if (wt_counter) apr_atomic_inc32(&wt_counter->responses);

   // get request, request_body and response body part
   const std::string &request_data = request_config_data->request_data;
   const std::string &request_body_data = request_config_data->request_body_data;
   const std::string &response_body_data = request_config_data->response_body_data;

   // Check body presence
   bool has_request_body = !request_body_data.empty();
   bool has_response_body = !response_body_data.empty();
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] request_body = %s, response_body = %s", function_name, thread_id, to_char(has_request_body), to_char(has_response_body));

   // request data is valid?
   if (!request_data.empty())
   {
      // create record data
      const std::string record_data = build_record_data(ctx, uuid, appid, response.data, has_request_body, has_response_body);

      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] search for output header that can disable the whole tracking", function_name, thread_id);

      // Check if either the status code or any response header disables tracking
      if (is_excluded_by_status_code(ctx) || is_excluded_by_response_header(ctx))
      {
         rollback_counters(ctx, has_request_body, has_response_body);

         // Exit
         if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         {
            std::string elapsed { to_string(apr_time_now() - start) };
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
         }

         return OK;
      }

      // write to file
      write_record_and_metrics(ctx, uuid, appid, record_data, response.elapsed, has_request_body, has_response_body);
   }
   else
   {
      if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] request data is NULL!! Nothing to do!", function_name, thread_id);
   }

   // Exit
   if (APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      std::string elapsed { to_string(apr_time_now() - start) };
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d) - %s", function_name, thread_id, OK, elapsed.c_str());
   }

   return OK;
}

catch (const std::exception &err)
{
   const char *function_name = "res::log_transaction_impl()";

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(r->request_config, &web_tracking_module));
   if (request_config_data && APLOG_R_IS_LEVEL(r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] caught unexpected exception (cause: %s)", function_name, thread_id, err.what());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, r, "%s: [%ld] end (%d)", function_name, thread_id, DECLINED);
   }

   return DECLINED;
}

std::string url_encode(const std::string &value)
{
   std::ostringstream escaped;
   escaped.fill('0');
   escaped << std::hex;

   for (std::string::const_iterator i = value.begin(), n = value.end(); i != n; ++i)
   {
       std::string::value_type c = (*i);

       // Keep alphanumeric and other accepted characters intact
       if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || c == '=' || c == '&')
       {
           escaped << c;
           continue;
       }

       // Any other characters are percent-encoded
       escaped << std::uppercase;
       escaped << '%' << std::setw(2) << int { static_cast<unsigned char>(c) };
       escaped << std::nouppercase;
   }

   return escaped.str();
}

// state shared by the helper functions of wt_input_filter_impl
struct input_filter_call
{
   ap_filter_t *f;
   apr_bucket_brigade *bb;
   ap_input_mode_t mode;
   apr_read_type_e block;
   apr_off_t readbytes;
   wt_request_config_data *request_config_data;
};

// name of the input modes that are just passed through, nullptr for any other mode
// (no log: there is no request config data here, so no log level)
static const char *pass_through_mode_name(ap_input_mode_t mode)
{
   switch (mode)
   {
      case AP_MODE_EXHAUSTIVE: return "AP_MODE_EXHAUSTIVE";
      case AP_MODE_EATCRLF: return "AP_MODE_EATCRLF";
      case AP_MODE_SPECULATIVE: return "AP_MODE_SPECULATIVE";
      case AP_MODE_INIT: return "AP_MODE_INIT";
      default: return nullptr;
   }
}

// retrieve the filter context and check that it belongs to the current request
// nullptr is returned when the request body must not be read (a context of another request is deleted)
static wt_input_filter_cpp *get_valid_input_context(const input_filter_call &c)
{
   const char *function_name = "inp::get_valid_input_context()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   wt_input_filter_cpp *ctx = static_cast<wt_input_filter_cpp *>(f->ctx);

   if (!ctx)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the filter context is null!", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
      }

      return nullptr;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] URI = %s", function_name, thread_id, ctx->uri.c_str());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] uuid = %s", function_name, thread_id, ctx->uuid.c_str());
   }

   if (request_config_data->uuid != ctx->uuid)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] uuid is different from what was expected, so something wrong happened for this request", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
      }

      // delete input filter context
      f->ctx = nullptr;
      delete ctx;

      return nullptr;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);

   return ctx;
}

// update the elapsed times of the filter and the module overhead of the request, then log them
static void update_input_elapsed_times(const input_filter_call &c, wt_input_filter_cpp *ctx, apr_time_t start_filter, apr_status_t status = 0)
{
   const char *function_name = "inp::update_input_elapsed_times()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   // update elapsed times
   apr_time_t end_filter = apr_time_now();
   ctx->elapsed += end_filter - start_filter;

   // update module overhead for request
   request_config_data->module_overhead_for_current_request += ctx->elapsed;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      apr_time_t elapsed = end_filter - ctx->start_i;
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, status, f->r, "%s: [%ld] ELAPSED TIMES: total = %s, filter = %s",
                    function_name, thread_id, to_string(elapsed).c_str(), to_string(ctx->elapsed).c_str());
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// remove from the (url encoded) request body the query string parameters to be excluded
static void remove_query_string_parameters(const input_filter_call &c, wt_input_filter_cpp *ctx)
{
   const char *function_name = "inp::remove_query_string_parameters()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   for (auto &parameter_re : parameters_re)
   {
      try
      {
         if (std::smatch match;
            std::regex_search(ctx->body, match, parameter_re))
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] found a query string parameter to be removed", function_name, thread_id);

            // remove header
            ctx->body.erase(match.position(), match.length());

            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] removed query string parameter, new body length = %ld", function_name, thread_id, ctx->body.length());
         }
      }

      catch (const std::exception &e)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] search for query string parameters failed because of %s", function_name, thread_id, e.what());
      }
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// save the request body (or the query string) into the request config data and update the counters
static void store_request_body(const input_filter_call &c, wt_input_filter_cpp *ctx)
{
   const char *function_name = "inp::store_request_body()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   if (request_config_data->conf->log_enabled)
   {
      if (ctx->query_string)
      {
         // Add as a query string and not as a request body
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] scan for query string parameters to be removed ...", function_name, thread_id);

         // url encode query string
         ctx->body.assign(url_encode(ctx->body));

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] body = %s", function_name, thread_id, ctx->body.c_str());

         remove_query_string_parameters(c, ctx);

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] scan for query string parameters to be removed done", function_name, thread_id);

         if (!ctx->body.empty())
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] body = %s", function_name, thread_id, ctx->body.c_str());

            // Add the query string as header "*Post"
            request_config_data->request_body_data = { "*Post: " + ctx->body };

            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] final query string parameters = %s", function_name, thread_id, request_config_data->request_body_data.c_str());
         }
         else
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] final query string parameters is empty", function_name, thread_id);
         }
      }
      else
      {
         // BASE64 encoding
         apr_time_t start_b64 = apr_time_now();
         std::string record_b64 = base64encode(ctx->body);
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] BASE64 encoding elapsed time = %s",
                          function_name, thread_id, to_string(apr_time_now() - start_b64).c_str());

         // request body data
         request_config_data->request_body_data = { "\"**REQUEST_BODY**\"|" + record_b64 };
      }
   }
   else
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] nothing to save since there isn't a configured access file", function_name, thread_id);
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] **** FINISH END OF REQUEST BODY ****", function_name, thread_id);

   // increment counter
   apr_atomic_inc32(&request_config_data->conf->request_bodies);
   if (wt_counter) apr_atomic_inc32(&wt_counter->request_bodies);

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// read the request body from the buckets of the brigade and append it to the filter context body
// true if the filter has to go on; false if it must stop: in this case the filter context has been deleted
// and "status" is the value to be returned. "eos" is set when the end of stream bucket has been found
static bool read_request_body_buckets(const input_filter_call &c, wt_input_filter_cpp *ctx, apr_time_t start_filter, apr_status_t &status, bool &eos)
{
   const char *function_name = "inp::read_request_body_buckets()";

   ap_filter_t *f = c.f;
   apr_bucket_brigade *bb = c.bb;
   wt_request_config_data *request_config_data = c.request_config_data;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   eos = false;

   for (apr_bucket *b = APR_BRIGADE_FIRST(bb); b != APR_BRIGADE_SENTINEL(bb); b = APR_BUCKET_NEXT(b))
   {
      if (APR_BUCKET_IS_EOS(b))
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end of stream bucket found", function_name, thread_id);

         eos = true;
         break;
      }

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] reading from bucket ...", function_name, thread_id);

      // read from bucket
      const char *buffer;
      apr_size_t bytes;
      if (auto rv = apr_bucket_read(b, &buffer, &bytes, APR_BLOCK_READ);
         rv != APR_SUCCESS)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, rv, f->r, "%s: [%ld] failed reading from bucket", function_name, thread_id);

         update_input_elapsed_times(c, ctx, start_filter, rv);

         // Delete active filter context
         f->ctx = nullptr;
         delete ctx;

         status = rv;

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

         return false;
      }

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] read %ld bytes", function_name, thread_id, bytes);

      if (bytes == 0) continue;

      if (((ctx->body.length() + bytes) / 1'048'576L) > request_config_data->conf->body_limit)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] exceeded the body limit", function_name, thread_id);

         if (!ctx->trace_uri)
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the tracking will be cancelled", function_name, thread_id);

            update_input_elapsed_times(c, ctx, start_filter);

            // Delete active filter context
            f->ctx = nullptr;
            delete ctx;

            status = APR_SUCCESS;

            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

            return false;
         }

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] forced to continue cause at least a trace uri matched", function_name, thread_id);
      }

      // add read bytes
      ctx->body.append(buffer, bytes);
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] partial bytes read so far = %ld", function_name, thread_id, ctx->body.length());
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));

   return true;
}

// handle the AP_MODE_GETLINE mode: the request body of a chunked request is complete after three consecutive calls
static apr_status_t handle_getline(const input_filter_call &c)
{
   const char *function_name = "inp::handle_getline()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] mode = AP_MODE_GETLINE", function_name, thread_id);
   }

   wt_input_filter_cpp *ctx = get_valid_input_context(c);

   if (ctx)
   {
      if (!ctx->body.empty() && ctx->content_length_i == 0 && ++ctx->getline == 3)
      {
         apr_time_t start_filter = apr_time_now();
         if (ctx->start_i == 0) ctx->start_i = start_filter;

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         {
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] **** START END OF REQUEST BODY (AP_MODE_GETLINE) ****", function_name, thread_id);
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] read all bytes (transfer-encoding chunked)", function_name, thread_id);
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] total bytes read = %ld", function_name, thread_id, ctx->body.length());
         }

         store_request_body(c, ctx);
         update_input_elapsed_times(c, ctx, start_filter);

         // Delete active filter context
         f->ctx = nullptr;
         delete ctx;
      }
      else
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] mode = AP_MODE_GETLINE, count = %d", function_name, thread_id, ctx->getline);

         if (ctx->getline == 3)
         {
            // Delete active filter context
            f->ctx = nullptr;
            delete ctx;
         }
      }
   }

   apr_status_t status = ap_get_brigade(f->next, c.bb, c.mode, c.block, c.readbytes);

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

   return status;
}

// handle the AP_MODE_READBYTES mode: the filter context is deleted when the request body is complete, when the end of stream is reached or when an error occurs,
// otherwise it is kept so the next bytes (or the AP_MODE_GETLINE calls of a chunked request) can go on with it
static apr_status_t handle_readbytes(const input_filter_call &c)
{
   const char *function_name = "inp::handle_readbytes()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] mode = AP_MODE_READBYTES", function_name, thread_id);
   }

   wt_input_filter_cpp *ctx = get_valid_input_context(c);

   if (!ctx)
   {
      apr_status_t status = ap_get_brigade(f->next, c.bb, c.mode, c.block, c.readbytes);

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

      return status;
   }

   // reset AP_MODE_GETLINE count to zero because there are bytes to read
   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] reset AP_MODE_GETLINE count to zero", function_name, thread_id);
   ctx->getline = 0;

   // Initialize timestamp
   apr_time_t start_filter = apr_time_now();
   if (ctx->start_i == 0) ctx->start_i = start_filter;

   // read data bytes
   apr_status_t status = ap_get_brigade(f->next, c.bb, c.mode, c.block, c.readbytes);

   if (status != APR_SUCCESS)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, status, f->r, "%s: [%ld] ap_get_brigade failed", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, status, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);
      }

      // Delete active filter context
      f->ctx = nullptr;
      delete ctx;

      return status;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] ap_get_brigade() = APR_SUCCESS", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] content_length = %ld", function_name, thread_id, ctx->content_length_i);
   }

   bool eos = false;
   if (!read_request_body_buckets(c, ctx, start_filter, status, eos))
   {
      // the filter context has been deleted
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

      return status;
   }

   if (!ctx->body.empty() && ctx->body.length() == ctx->content_length_i)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] **** START END OF REQUEST BODY (AP_MODE_READBYTES) ****", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] read all content-length bytes", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] total bytes read = %ld", function_name, thread_id, ctx->body.length());
      }

      store_request_body(c, ctx);
      update_input_elapsed_times(c, ctx, start_filter);

      // the request body is complete: delete the active filter context
      f->ctx = nullptr;
      delete ctx;
   }
   else if (eos)
   {
      // no more bytes will come: delete the active filter context, there is nothing more to record
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end of stream with a request body not matching the content length (bytes read = %ld, content_length = %ld), nothing to record", function_name, thread_id, ctx->body.length(), ctx->content_length_i);

      f->ctx = nullptr;
      delete ctx;
   }
   else
   {
      // the request body is partial: keep the filter context so the next bytes are appended to it
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the request body is not complete yet (bytes read = %ld, content_length = %ld), the filter context is kept", function_name, thread_id, ctx->body.length(), ctx->content_length_i);

      ctx->elapsed += apr_time_now() - start_filter;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, APR_SUCCESS);

   return APR_SUCCESS;
}

extern "C" apr_status_t wt_input_filter_impl(ap_filter_t *f, apr_bucket_brigade *bb, ap_input_mode_t mode, apr_read_type_e block, apr_off_t readbytes)
try 
{
   const char *function_name = "inp::wt_input_filter_impl()";

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(f->r->request_config, &web_tracking_module));
   if (!request_config_data)
   {
      // request body without a tracked request is a weird case!
      // (nothing can be logged here: the log level is stored in the request config data)
      ap_remove_output_filter(f);
      return ap_get_brigade(f->next, bb, mode, block, readbytes);
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] readbytes = %ld", function_name, thread_id, readbytes);
   }

   const input_filter_call call { .f = f, .bb = bb, .mode = mode, .block = block, .readbytes = readbytes, .request_config_data = request_config_data };

   apr_status_t status;
   if (const char *mode_name = pass_through_mode_name(mode))
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] mode = %s", function_name, thread_id, mode_name);

      status = ap_get_brigade(f->next, bb, mode, block, readbytes);
   }
   else if (mode == AP_MODE_GETLINE)
   {
      status = handle_getline(call);
   }
   else if (mode == AP_MODE_READBYTES)
   {
      status = handle_readbytes(call);
   }
   else
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] mode = %d", function_name, thread_id, mode);

      status = APR_ENOTIMPL;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

   return status;
}

catch (const std::exception &err)
{
   const char *function_name = "inp::wt_input_filter_impl()";

   // retrieve filter context object
   wt_input_filter_cpp *ctx = static_cast<wt_input_filter_cpp *>(f->ctx);

   if (ctx)
   {
      f->ctx = nullptr;
      delete ctx;      
   }

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(f->r->request_config, &web_tracking_module));

   if (request_config_data && APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] caught unexpected exception (cause: %s)", function_name, thread_id, err.what());

   apr_status_t status = ap_get_brigade(f->next, bb, mode, block, readbytes);

   if (request_config_data && APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

   return status;
}

void free_data(void *data)
{
   char *to_be_deleted = static_cast<char *>(data);
   if (to_be_deleted) delete[] to_be_deleted;
}

// state shared by the helper functions of wt_output_filter_impl
struct output_filter_call
{
   ap_filter_t *f;
   wt_request_config_data *request_config_data;
   wt_output_filter_cpp *ctx;
   apr_time_t start_filter;
};

// outcome of the processing of a bucket
enum class bucket_result
{
   next,    // go on with the next bucket
   pass,    // stop: the filter context has been deleted, the brigade must be passed to the next filter
   failure  // stop: the filter context has been deleted, the failure status must be returned
};

// retrieve the filter context and check that it belongs to the current request
// nullptr is returned when the brigade must be just passed through (a context of another request is deleted)
static wt_output_filter_cpp *get_valid_output_context(ap_filter_t *f, wt_request_config_data *request_config_data)
{
   const char *function_name = "out::get_valid_output_context()";

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   wt_output_filter_cpp *ctx = static_cast<wt_output_filter_cpp *>(f->ctx);

   if (!ctx)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the filter context is null!", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
      }

      return nullptr;
   }

   // print information out
   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] URI = %s", function_name, thread_id, ctx->uri.c_str());
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] uuid = %s", function_name, thread_id, ctx->uuid.c_str());
   }

   // ensure the request-config uuid and filter-context uuid are identical
   if (request_config_data->uuid != ctx->uuid)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] uuid is different from what was expected, so something wrong happened for this request", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
      }

      // delete output filter context
      f->ctx = nullptr;
      delete ctx;

      return nullptr;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);

   return ctx;
}

// update the elapsed times of the filter and the module overhead of the request, then log them
static void update_output_elapsed_times(const output_filter_call &c)
{
   const char *function_name = "out::update_output_elapsed_times()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   // update elapsed times
   apr_time_t end_filter = apr_time_now();
   ctx->elapsed += end_filter - c.start_filter;

   // update module overhead for request
   request_config_data->module_overhead_for_current_request += ctx->elapsed;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      apr_time_t elapsed = end_filter - ctx->start_o;
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] ELAPSED TIMES: total = %s, filter = %s",
                    function_name, thread_id, to_string(elapsed).c_str(), to_string(ctx->elapsed).c_str());
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// deal with a compressed response body: count it and inflate it when configured
static void handle_compressed_response_body(const output_filter_call &c, const char *content_encoding)
{
   const char *function_name = "out::handle_compressed_response_body()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the response body is compressed (%s)", function_name, thread_id, content_encoding);
   }

   // increment counter
   apr_atomic_inc32(&request_config_data->conf->response_with_compressed_bodies);
   if (wt_counter) apr_atomic_inc32(&wt_counter->response_with_compressed_bodies);

   if (request_config_data->conf->inflate_response == 1)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the response body must be inflated", function_name, thread_id);

      if (!ctx->body.empty())
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         {
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] payload length (deflated) = %ld", function_name, thread_id, ctx->body.length());
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] inflate the payload", function_name, thread_id);
         }

         std::string inflated = wt_inflate(ctx->body, !std::strcmp(content_encoding, "gzip") ? 47 : 31);

         if (!inflated.empty())
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] payload length (inflated) = %ld", function_name, thread_id, inflated.length());

            ctx->body.assign(inflated);
         }
         else
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] payload not inflated (failure)", function_name, thread_id);
         }
      }
      else
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] weird content-encoding because there is nothing to inflate", function_name, thread_id);
      }
   }
   else
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the response must be left deflated", function_name, thread_id);
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// save the (encoded) response body into the request config data when the limits allow it
static void save_response_body(const output_filter_call &c)
{
   const char *function_name = "out::save_response_body()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   if (request_config_data->conf->log_enabled)
   {
      if (ctx->body.length() > 0 && 
            ((ctx->body.length() / 1'048'576L) <= request_config_data->conf->body_limit || ctx->trace_uri))
      {
         // BASE64 encoding
         apr_time_t start_b64 = apr_time_now();
         std::string record_b64 = base64encode(ctx->body);
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] BASE64 encoding elapsed time = %s",
                          function_name, thread_id, to_string(apr_time_now() - start_b64).c_str());

         // response body data
         request_config_data->response_body_data = { "\"**RESPONSE_BODY**\"|" + record_b64 };
      }
      else
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] payload length is greater than body_limit and the request is not a traced uri, skip response body", function_name, thread_id);
      }
   }
   else
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] nothing to save since there isn't a configured access file", function_name, thread_id);
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// Prepare and save the response body into the field response_body_data of request_config_data object
// WARNING: the output filter context won't be deallocated
static void wt_output_filter_response_body(ap_filter_t *f, wt_output_filter_cpp *ctx, apr_time_t start_filter)
{
   const char *function_name = "out::wt_output_filter_response_body()";

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(f->r->request_config, &web_tracking_module));

   // nothing can be logged here: the log level is stored in the request config data
   if (!request_config_data) return;

   const output_filter_call c { .f = f, .request_config_data = request_config_data, .ctx = ctx, .start_filter = start_filter };

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   if (ctx->is_enabled_output_filter)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      {
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] **** START END OF RESPONSE BODY ****", function_name, thread_id);
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] total bytes read = %ld", function_name, thread_id, ctx->body.length());
      }

      if (!ctx->body.empty())
      {
         if (const char *ce = apr_table_get(f->r->headers_out, "Content-Encoding");
               ce && (!std::strcmp(ce, "deflate") || !std::strcmp(ce, "gzip")))
            handle_compressed_response_body(c, ce);

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] payload length = %ld", function_name, thread_id, ctx->body.length());

         save_response_body(c);

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] **** FINISH END OF RESPONSE BODY ****", function_name, thread_id);

         // increment counter
         apr_atomic_inc32(&request_config_data->conf->response_bodies);
         if (wt_counter) apr_atomic_inc32(&wt_counter->response_bodies);

         update_output_elapsed_times(c);
      }
      else
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] payload length = 0, nothing to do", function_name, thread_id);
      }
   }
   else
   {
      ctx->elapsed += apr_time_now() - start_filter;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// stop tracking the response body
// when there are headers to be removed the filter goes on (without reading the body), otherwise the brigade is just passed through
// true if the filter has to go on; false if the filter context has been deleted and the brigade must be passed through
static bool disable_output_body_tracking(const output_filter_call &c)
{
   const char *function_name = "out::disable_output_body_tracking()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   if (!ctx->is_enabled_output_header)
   {
      update_output_elapsed_times(c);

      // Delete active filter context
      f->ctx = nullptr;
      delete ctx;

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

      return false;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] forced to continue cause there are headers to be removed", function_name, thread_id);

   ctx->is_enabled_output_filter = false;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));

   return true;
}

// apply the response body rules based on the response headers (content type and content length)
// true if the filter has to go on; false if the filter context has been deleted and the brigade must be passed through
static bool apply_response_content_rules(const output_filter_call &c)
{
   const char *function_name = "out::apply_response_content_rules()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   if (f->r->headers_out && ctx->is_enabled_output_filter)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] request_rec is present, search Content_Type", function_name, thread_id);

      if (request_config_data->conf->response_body_type == e_content && !ctx->trace_uri)
      {
         const char *content_type = apr_table_get(f->r->headers_out, "Content-Type");
         if (!content_type)
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] response header content-type is empty", function_name, thread_id);

            bool go_on = disable_output_body_tracking(c);

            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(go_on));

            return go_on;
         }

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] Content-Type = %s", function_name, thread_id, content_type);

         const char *ct_matched = search_regex_table(content_type, request_config_data->conf->content_table);
         if (!ct_matched)
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] not matched any configured content types", function_name, thread_id);

            bool go_on = disable_output_body_tracking(c);

            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(go_on));

            return go_on;
         }

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] Content-Type matched = %s", function_name, thread_id, ct_matched);

         if (const char *content_length = apr_table_get(f->r->headers_out, "Content-Length"))
         {
            unsigned long cl = std::stoul(content_length);
            unsigned long clinmb = cl / 1'048'576L;
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] content length in MB = %lu", function_name, thread_id, clinmb);

            if (clinmb > request_config_data->conf->body_limit)
            {
               if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
                  ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the reponse header content-length exceeded the body limit", function_name, thread_id);

               bool go_on = disable_output_body_tracking(c);

               if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
                  ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(go_on));

               return go_on;
            }

            if (cl > 0) ctx->body.reserve(cl);
         }
      }
      else if (request_config_data->conf->response_body_type == e_always)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] response body type is always", function_name, thread_id);
      }
      else if (ctx->trace_uri)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] forced to continue cause at least a trace uri matched (output_header: %s)", function_name, thread_id, to_char(ctx->is_enabled_output_header));
      }
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));

   return true;
}

// apply the rules to be followed when the response body exceeds the body limit
// true if the filter has to go on; false if the filter context has been deleted and the brigade must be passed through
static bool apply_body_limit_rules(const output_filter_call &c)
{
   const char *function_name = "out::apply_body_limit_rules()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] exceeded the body limit", function_name, thread_id);
   }

   if (!ctx->is_enabled_output_header && !ctx->trace_uri)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the tracking will be cancelled", function_name, thread_id);

      update_output_elapsed_times(c);

      // Delete active filter context
      f->ctx = nullptr;
      delete ctx;

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(false));

      return false;
   }

   if (!ctx->trace_uri)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] forced to continue cause there are headers to be removed", function_name, thread_id);

      ctx->is_enabled_output_filter = false;
   }
   else
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] forced to continue cause at least a trace uri matched (output_header: %s)", function_name, thread_id, to_char(ctx->is_enabled_output_header));
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%s)", function_name, thread_id, to_char(true));

   return true;
}

// append the bytes read from a bucket to the response body, skipping the response headers (when they are part of the data)
static void append_response_chunk(const output_filter_call &c, const char *buffer, size_t bytes)
{
   const char *function_name = "out::append_response_chunk()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   if (!ctx->headers_found)
   {
      std::string scan { buffer, bytes };

      if (auto end_of_headers = scan.find("\r\n\r\n");
         end_of_headers != std::string::npos)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] found the end of the header part (%ld) [WINDOWS]", function_name, thread_id, end_of_headers);

         ctx->body.assign(scan.substr(end_of_headers + 4));
         ctx->headers_found = true;
      }
      else if (end_of_headers = scan.find("\n\n");
               end_of_headers != std::string::npos)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] found the end of the header part (%ld) [UNIX/MACOS]", function_name, thread_id, end_of_headers);

         ctx->body.assign(scan.substr(end_of_headers + 2));
         ctx->headers_found = true;
      }
      else
      {
         ctx->body.append(scan);
      }
   }
   else
   {
      // add read bytes
      ctx->body.append(buffer, bytes);
   }
   
   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] partial bytes read so far = %ld", function_name, thread_id, ctx->body.length());

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// remove the response headers to be excluded from the data of a bucket
// WARNING: the bucket is replaced when its data change, so "b" is updated
static void remove_headers_from_bucket(const output_filter_call &c, apr_bucket *&b, const char *buffer, size_t bytes)
{
   const char *function_name = "out::remove_headers_from_bucket()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
   {
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] scan for response headers to be removed ...", function_name, thread_id);
   }

   bool headers_found = false;
   std::string scan { buffer, bytes };

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] scan = %s", function_name, thread_id, scan.c_str());

   for (auto &header_re : headers_re)
   {
      try
      {
         if (std::smatch match;
             std::regex_search(scan, match, header_re))
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] found a response header to be excluded", function_name, thread_id);

            // remove header
            scan.erase(match.position(), match.length());
            headers_found = true;

            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] removed found response header, new bucket length = %ld", function_name, thread_id, scan.length());
         }
      }

      catch (const std::exception &e)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] search for response headers failed because of %s", function_name, thread_id, e.what());
      }
   }

   if (headers_found)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] there is the need to override the current bucket", function_name, thread_id);

      // add new bucket
      if (!scan.empty())
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] new bucket data = %s", function_name, thread_id, scan.c_str());

         // delete current bucket
         apr_bucket *bt = APR_BUCKET_NEXT(b);
         apr_bucket_delete(b);
         b = bt;
         char *bucket_data = new char[scan.length()];
         std::memcpy(bucket_data, scan.c_str(), scan.length());
         apr_bucket *ours = apr_bucket_heap_create(bucket_data, scan.length(), free_data, f->c->bucket_alloc);
         APR_BUCKET_INSERT_BEFORE(b, ours);
         b = ours;

         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] current bucket deleted and new bucket added", function_name, thread_id);
      }
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] scan for response headers to be removed done", function_name, thread_id);

   if (auto end_of_headers = scan.find("\r\n\r\n");
       end_of_headers != std::string::npos)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] found the end of the header part [WINDOWS]", function_name, thread_id);
      ctx->is_enabled_output_header = false;
   }
   else if (end_of_headers = scan.find("\n\n");
            end_of_headers != std::string::npos)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] found the end of the header part [UNIX/MACOS]", function_name, thread_id);

      ctx->is_enabled_output_header = false;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

// process a bucket of the brigade
// "failure_status" is set when the result is bucket_result::failure
static bucket_result process_output_bucket(const output_filter_call &c, apr_bucket *&b, apr_status_t &failure_status)
{
   const char *function_name = "out::process_output_bucket()";

   ap_filter_t *f = c.f;
   wt_request_config_data *request_config_data = c.request_config_data;
   wt_output_filter_cpp *ctx = c.ctx;

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] reading from bucket ...", function_name, thread_id);

   const char *buffer;
   size_t bytes = 0;
   if (apr_status_t rv = apr_bucket_read(b, &buffer, &bytes, APR_BLOCK_READ);
       rv != APR_SUCCESS)
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, rv, f->r, "%s: [%ld] failure when reading from bucket", function_name, thread_id);

      update_output_elapsed_times(c);

      // Delete active filter context
      f->ctx = nullptr;
      delete ctx;

      failure_status = rv;

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);

      return bucket_result::failure;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] read %ld bytes", function_name, thread_id, bytes);

   if (bytes == 0)
   {
      if (ctx->body.length() > 0)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] append a logical EOS because read 0 bytes from latest bucket", function_name, thread_id);

         ctx->is_logical_eos = true;
      }

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);

      return bucket_result::next;
   }

   // reset logical eos
   ctx->is_logical_eos = false;

   // check if maximum body length is reached
   if (((ctx->body.length() + bytes) / 1'048'576L) > request_config_data->conf->body_limit && !apply_body_limit_rules(c))
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);

      return bucket_result::pass;
   }

   if (ctx->is_enabled_output_filter) append_response_chunk(c, buffer, bytes);

   if (ctx->is_enabled_output_header) remove_headers_from_bucket(c, b, buffer, bytes);

   if (!ctx->is_enabled_output_filter && !ctx->is_enabled_output_header)
   {
      update_output_elapsed_times(c);

      // Delete active filter context
      f->ctx = nullptr;
      delete ctx;

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);

      return bucket_result::pass;
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);

   return bucket_result::next;
}

extern "C" apr_status_t wt_output_filter_impl(ap_filter_t *f, apr_bucket_brigade *bb)
try 
{
   const char *function_name = "out::wt_output_filter_impl()";

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(f->r->request_config, &web_tracking_module));
   if (!request_config_data)
   {
      // response without a tracked request is a weird case!
      // (nothing can be logged here: the log level is stored in the request config data)
      ap_remove_output_filter(f);
      return ap_pass_brigade(f->next, bb);
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   // pass the brigade to the next filter and log the outcome
   auto pass_brigade = [&]() -> apr_status_t
   {
      apr_status_t status = ap_pass_brigade(f->next, bb);

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

      return status;
   };

   wt_output_filter_cpp *ctx = get_valid_output_context(f, request_config_data);
   if (!ctx) return pass_brigade();

   // Initialize timestamp
   apr_time_t start_filter = apr_time_now();
   if (ctx->start_o == 0) ctx->start_o = start_filter;

   const output_filter_call c { .f = f, .request_config_data = request_config_data, .ctx = ctx, .start_filter = start_filter };

   // empty brigade
   if (APR_BRIGADE_EMPTY(bb))
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the given brigade is empty", function_name, thread_id);

      // logical eos?
      if (ctx->is_logical_eos)
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] **** LOGICAL EOS ****", function_name, thread_id);

         wt_output_filter_response_body(f, ctx, start_filter);
      }
      
      // Delete active filter context
      f->ctx = nullptr;
      delete ctx;
      
      return pass_brigade();
   }

   if (!apply_response_content_rules(c)) return pass_brigade();

   for (apr_bucket *b = APR_BRIGADE_FIRST(bb); b != APR_BRIGADE_SENTINEL(bb); b = APR_BUCKET_NEXT(b))
   {
      if (APR_BUCKET_IS_EOS(b))
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] **** EOS ****", function_name, thread_id);

         wt_output_filter_response_body(f, ctx, start_filter);

         // Delete active filter context
         f->ctx = nullptr;
         delete ctx;

         return pass_brigade();
      }

      apr_status_t failure_status = APR_SUCCESS;
      switch (process_output_bucket(c, b, failure_status))
      {
         case bucket_result::next:
            break;

         case bucket_result::pass:
            return pass_brigade();

         case bucket_result::failure:
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, failure_status);

            return failure_status;
      }
   }

   // update elapsed output filter
   ctx->elapsed += apr_time_now() - start_filter;

   return pass_brigade();
}

catch (const std::exception &err)
{
   const char *function_name = "out::wt_output_filter_impl()";

   // retrieve filter object
   wt_output_filter_cpp *ctx = static_cast<wt_output_filter_cpp *>(f->ctx);

   if (ctx)
   {
      // Delete active filter context object
      f->ctx = nullptr;
      delete ctx;      
   }

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(f->r->request_config, &web_tracking_module));

   if (request_config_data && APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] caught unexpected exception (cause: %s)", function_name, thread_id, err.what());

   apr_status_t status = ap_pass_brigade(f->next, bb);

   if (request_config_data && APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

   return status;
}

// remove the configured headers from the response headers (HTTP/2 only: executed once, on the first brigade received)
static void remove_http2_output_headers(ap_filter_t *f, wt_request_config_data *request_config_data)
{
   const char *function_name = "out::remove_http2_output_headers()";

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   t_set_table *local_set = static_cast<t_set_table *>(request_config_data->conf->output_header_set);
   for (const std::string &header_to_be_removed: *local_set)
   {
      // check if the header is present
      if (const char *value = apr_table_get(f->r->headers_out, header_to_be_removed.c_str()); value)
      {
         request_config_data->removed_headers[header_to_be_removed] = value;
         apr_table_unset(f->r->headers_out, header_to_be_removed.c_str());

         if (apr_table_get(f->r->headers_out, header_to_be_removed.c_str()))
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level)) 
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] failed to remove response header %s", function_name, thread_id, header_to_be_removed.c_str());
         }
         else
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level)) 
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] removed response header %s", function_name, thread_id, header_to_be_removed.c_str());
         }
      }
      else if (value = apr_table_get(f->r->err_headers_out, header_to_be_removed.c_str()); value)
      {
         request_config_data->removed_headers[header_to_be_removed] = value;
         apr_table_unset(f->r->err_headers_out, header_to_be_removed.c_str());
         
         if (apr_table_get(f->r->err_headers_out, header_to_be_removed.c_str()))
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level)) 
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] failed to remove custom response header %s", function_name, thread_id, header_to_be_removed.c_str());
         }
         else
         {
            if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level)) 
               ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] removed custom response header %s", function_name, thread_id, header_to_be_removed.c_str());
         }
      }
      else
      {
         if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level)) 
            ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] not found response header %s", function_name, thread_id, header_to_be_removed.c_str());
      }
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end", function_name, thread_id);
}

extern "C" apr_status_t wt_remove_headers_filter_impl(ap_filter_t *f, apr_bucket_brigade *bb)
{
   const char *function_name = "out::wt_remove_headers_filter_impl()";

   wt_request_config_data *request_config_data = static_cast<wt_request_config_data *>(ap_get_module_config(f->r->request_config, &web_tracking_module));
   if (!request_config_data)
   {
      // response without a tracked request is a weird case!
      // (nothing can be logged here: the log level is stored in the request config data)
      ap_remove_output_filter(f);
      return ap_pass_brigade(f->next, bb);
   }

   if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
      ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] start", function_name, thread_id);

   // pass the brigade to the next filter and log the outcome
   auto pass_brigade = [&]() -> apr_status_t
   {
      ap_remove_output_filter(f);
      apr_status_t status = ap_pass_brigade(f->next, bb);

      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] end (%d)", function_name, thread_id, status);

      return status;
   };

   // empty brigade
   if (APR_BRIGADE_EMPTY(bb))
   {
      if (APLOG_R_IS_LEVEL(f->r, request_config_data->log_level))
         ap_log_rerror(APLOG_MARK, request_config_data->log_level, 0, f->r, "%s: [%ld] the given brigade is empty", function_name, thread_id);

      return pass_brigade();
   }

   // remove output headers
   remove_http2_output_headers(f, request_config_data);
   return pass_brigade();
}

extern "C" void *value_set_allocate()
{
   return new t_set_table {};
}

extern "C" void value_set_delete(void *set)
{
   if (set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(set);
      delete local_set;
   }
}

extern "C" void value_set_add(void *set, const char *value)
{
   if (set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(set);
      local_set->insert(value);
   }
}

extern "C" unsigned int value_set_size(void *set)
{
   if (set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(set);
      return local_set->size();
   }

   return 0;
}

extern "C" const char **value_set_to_array(void *set, unsigned long *length)
{
   if (set)
   {
      t_set_table *local_set = static_cast<t_set_table *>(set);
      
      // empty
      if (local_set->empty())
      {
         *length = 0;
         return nullptr;
      }
      
      // with values
      *length = local_set->size();
      const char **array = new const char *[local_set->size()];
      unsigned int i = 0;
      for (auto &value : *local_set) array[i++] = value.c_str();
      return array;
   }

   *length = 0;
   return nullptr;
}

extern "C" void value_set_delete_array(const char **array)
{
   if (array) delete [] array;
}

bool value_set_contains(void *set, const char *value)
{
   if (set && value)
   {
      t_set_table *local_set = static_cast<t_set_table *>(set);
      return local_set->contains(value);
   }

   return false;
}

const char *value_set_starts_with(void *set, const char *value)
{
   if (set && value)
   {
      std::string_view v_value { value };
      t_set_table *local_set = static_cast<t_set_table *>(set);
      for (const std::string &uri : *local_set)
      {
         if (v_value.starts_with(uri)) return uri.c_str();
      }
   }

   return nullptr;
}

extern "C" void *value_iset_allocate()
{
   return new t_iset_table {};
}

extern "C" void value_iset_delete(void *set)
{
   if (set)
   {
      t_iset_table *local_set = static_cast<t_iset_table *>(set);
      delete local_set;
   }
}

extern "C" void value_iset_add(void *set, unsigned int value)
{
   if (set)
   {
      t_iset_table *local_set = static_cast<t_iset_table *>(set);
      local_set->insert(value);
   }
}

extern "C" unsigned int value_iset_size(void *set)
{
   if (set)
   {
      t_iset_table *local_set = static_cast<t_iset_table *>(set);
      return local_set->size();
   }

   return 0;
}

extern "C" unsigned int *value_iset_to_array(void *set, unsigned long *length)
{
   if (set)
   {
      t_iset_table *local_set = static_cast<t_iset_table *>(set);
      
      // empty
      if (local_set->empty())
      {
         *length = 0;
         return nullptr;
      }
      
      // with values
      *length = local_set->size();
      unsigned int *array = new unsigned int[local_set->size()];
      unsigned int i = 0;
      for (auto &value : *local_set) array[i++] = value;
      return array;
   }

   *length = 0;
   return nullptr;
}

extern "C" void value_iset_delete_array(unsigned int *array)
{
   if (array) delete [] array;
}

bool value_iset_contains(void *set, unsigned int value)
{
   if (set && value)
   {
      t_iset_table *local_set = static_cast<t_iset_table *>(set);
      return local_set->contains(value);
   }

   return false;
}
