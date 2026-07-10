#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <sys/stat.h>
#include <sstream>

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;

static bool read_all(const std::string &path, std::vector<u8> &out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    auto n = in.tellg();
    if (n <= 0) return true;
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(n));
    in.read(reinterpret_cast<char*>(out.data()), n);
    return true;
}

static u64 le64(const u8* p) {
    u64 v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<u64>(p[i]) << (8 * i);
    return v;
}

static u32 le32(const u8* p) {
    u32 v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<u32>(p[i]) << (8 * i);
    return v;
}

int main() {
    std::vector<u8> pk_data;
    std::vector<u8> ct_data;
    if (!read_all("pk.bin", pk_data)) {
        std::cerr << "cannot open pk.bin\n";
    }
    if (!read_all("secret.ct", ct_data)) {
        std::cerr << "cannot open secret.ct\n";
        return 1;
    }

    // Parse params heuristically from pk_data (fallback) and from params.json
    int B = 0, m_bits = 0, n_bits = 0, h_col_wt = 0;
    if (pk_data.size() >= 8) {
        // search for 'PVAC' in pk_data
        const char MAGIC[] = "PVAC";
        size_t pos_magic = std::string(reinterpret_cast<char*>(pk_data.data()), pk_data.size()).find(MAGIC);
        if (pos_magic != std::string::npos && pos_magic + 8 < pk_data.size()) {
            size_t p = pos_magic;
            p += 4; // PVAC
            u8 ver = pk_data[p++];
            u8 tag = pk_data[p++];
            // expect tag == 1 (pubkey)
            if (tag == 1 && p + 16 <= pk_data.size()) {
                B = static_cast<int>(le32(&pk_data[p])); p += 4;
                m_bits = static_cast<int>(le32(&pk_data[p])); p += 4;
                n_bits = static_cast<int>(le32(&pk_data[p])); p += 4;
                h_col_wt = static_cast<int>(le32(&pk_data[p])); p += 4;
            }
        } else {
            // fallback: heuristic scan for plausible params (B, m_bits, n_bits)
            for (size_t i = 0; i + 16 <= pk_data.size(); ++i) {
                int v1 = static_cast<int>(le32(&pk_data[i]));
                int v2 = static_cast<int>(le32(&pk_data[i+4]));
                int v3 = static_cast<int>(le32(&pk_data[i+8]));
                int v4 = static_cast<int>(le32(&pk_data[i+12]));
                if (v1 > 0 && v1 <= 65536 && v2 > 0 && v2 <= 65536 && v3 > 0 && v3 <= 65536 && v4 >= 0 && v4 <= 65536) {
                    B = v1; m_bits = v2; n_bits = v3; h_col_wt = v4;
                    break;
                }
            }
        }
    }

    // If params.json exists, prefer its values (reliable public params)
    struct stat st;
    if (::stat("params.json", &st) == 0) {
        std::ifstream pf("params.json");
        if (pf) {
            std::ostringstream ss; ss << pf.rdbuf();
            std::string s = ss.str();
            auto extract = [&](const std::string &key)->int {
                size_t p = s.find('"' + key + '"');
                if (p == std::string::npos) return -1;
                p = s.find(':', p);
                if (p == std::string::npos) return -1;
                ++p;
                while (p < s.size() && (s[p]==' '||s[p]=='\n' || s[p]=='\r')) ++p;
                size_t q = p;
                while (q < s.size() && (s[q]=='-' || (s[q]>='0' && s[q]<='9'))) ++q;
                if (q > p) return std::stoi(s.substr(p, q-p));
                return -1;
            };
            int pb = extract("b");
            int pm = extract("m_bits");
            int pn = extract("n_bits");
            int ph = extract("h_col_wt");
            if (pb > 0) B = pb;
            if (pm > 0) m_bits = pm;
            if (pn > 0) n_bits = pn;
            if (ph >= 0) h_col_wt = ph;
        }
    }

    // Parse bundle
    const std::string B_MAGIC = "OCTRA-HFHE-BTY02";
    size_t pos = 0;
    if (ct_data.size() < B_MAGIC.size() || !std::equal(B_MAGIC.begin(), B_MAGIC.end(), ct_data.begin())) {
        std::cerr << "bad secret.ct magic\n";
        return 1;
    }
    pos += B_MAGIC.size();
    if (pos + 8 > ct_data.size()) { std::cerr << "truncated bundle\n"; return 1; }
    u64 count = le64(&ct_data[pos]); pos += 8;

    std::ofstream out("challenge_v2.json");
    out << "{\n  \"params\": {\n";
    out << "    \"B\": " << B << ",\n";
    out << "    \"m_bits\": " << m_bits << ",\n";
    out << "    \"n_bits\": " << n_bits << ",\n";
    out << "    \"h_col_wt\": " << h_col_wt << "\n  },\n";
    out << "  \"ciphers\": [\n";

    size_t cipher_idx = 0;
    for (u64 ci = 0; ci < count; ++ci) {
        if (pos + 8 > ct_data.size()) { std::cerr << "truncated cipher length\n"; break; }
        u64 n = le64(&ct_data[pos]); pos += 8;
        if (pos + n > ct_data.size()) { std::cerr << "invalid cipher length\n"; break; }
        const u8* data = ct_data.data() + pos;
        size_t dlen = static_cast<size_t>(n);
        size_t p = 0;
        // expect PVAC header
        if (p + 6 > dlen) { pos += n; ++cipher_idx; continue; }
        if (!(data[0]=='P' && data[1]=='V' && data[2]=='A' && data[3]=='C')) { pos += n; ++cipher_idx; continue; }
        p += 4;
        u8 ver = data[p++];
        u8 tag = data[p++];
        // Now read slots u64, nL u64
        if (p + 8 + 8 > dlen) { pos += n; ++cipher_idx; continue; }
        u64 slots = le64(&data[p]); p += 8;
        u64 nL = le64(&data[p]); p += 8;
        // read layers
        for (u64 li = 0; li < nL; ++li) {
            if (p + 1 > dlen) { p = dlen; break; }
            u8 rule = data[p++];
            if (rule == 0) { // BASE
                if (p + 8 + 8 + 8 > dlen) { p = dlen; break; }
                p += 8 + 8 + 8;
            } else {
                if (p + 4 + 4 > dlen) { p = dlen; break; }
                p += 4 + 4;
            }
            // PC count u64
            if (p + 8 > dlen) { p = dlen; break; }
            u64 nPC = le64(&data[p]); p += 8;
            p += static_cast<size_t>(nPC) * 32;
        }
        // c0
        if (p + 8 > dlen) { pos += n; ++cipher_idx; continue; }
        u64 nc0 = le64(&data[p]); p += 8;
        p += static_cast<size_t>(nc0) * 16; // each fp is two u64 = 16 bytes
        // edges
        if (p + 8 > dlen) { pos += n; ++cipher_idx; continue; }
        u64 nE = le64(&data[p]); p += 8;

        // Write cipher header
        out << "    {\"id\": " << cipher_idx << ", \"edges\": [";
        bool first_edge_out = true;
        for (u64 ei = 0; ei < nE; ++ei) {
            if (p + 4 + 2 + 1 + 8 > dlen) { p = dlen; break; }
            u32 layer_id = le32(&data[p]); p += 4;
            u16 idx = static_cast<u16>(data[p] | (data[p+1]<<8)); p += 2;
            u8 ch = data[p++];
            u64 nw = le64(&data[p]); p += 8;
            // read first weight if present
            u64 w_lo = 0, w_hi = 0;
            if (nw > 0) {
                if (p + 16 > dlen) { p = dlen; break; }
                w_lo = le64(&data[p]); p += 8;
                w_hi = le64(&data[p]); p += 8;
                // skip remaining weights
                p += static_cast<size_t>(nw - 1) * 16;
            }
            // skip bitvec: u64 nbits; u64 nw; nw*u64
            if (p + 8 + 8 > dlen) { p = dlen; break; }
            u64 bv_nbits = le64(&data[p]); p += 8;
            u64 bv_nw = le64(&data[p]); p += 8;
            p += static_cast<size_t>(bv_nw) * 8;

            if (nw == 0) continue; // skip edges with empty weight array
            if (!first_edge_out) out << ",";
            first_edge_out = false;
            int sign = (ch == 0 ? 1 : -1);
            out << "{\"sign\":" << sign
                << ",\"idx\":" << idx
                << ",\"w_lo\":" << w_lo
                << ",\"w_hi\":" << w_hi << "}";
        }
        out << "]}" << (ci + 1 < count ? ",\n" : "\n");

        pos += n;
        ++cipher_idx;
    }

    out << "  ]\n}\n";
    out.close();

    std::cout << "Exported to challenge_v2.json | Ciphers: " << cipher_idx << std::endl;
    return 0;
}
