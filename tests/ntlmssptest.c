/* Copyright 2013-2022 Simo Sorce <simo@samba.org>, see COPYING for license */

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "config.h"

#ifndef	HOST_NAME_MAX
#include <sys/param.h>
#define	HOST_NAME_MAX	MAXHOSTNAMELEN
#endif

#include "../src/gssapi_ntlmssp.h"
#include "../src/gss_ntlmssp.h"

const char *hex_to_dump(const uint8_t *d, size_t s)
{
    static char hex_to_dump_str[1536];
    char format[] = " %02x";
    size_t t, i, j, k, p;
    bool print_trail = false;
    bool next_line = false;

    if (s > 256) t = 256;
    else t = s;

    for (i = 0, p = 0; i < t; i++) {
        snprintf(&hex_to_dump_str[p], 4, format, d[i]);
        p += 3;
        k = (i + 1) % 16;
        if (i + 1 == t) {
            print_trail = true;
            next_line = false;
        } else if (k == 0) {
            print_trail = true;
            next_line = true;
        }
        if (print_trail) {
            for (j = 16 - k + 1; j > 0; j--) {
                hex_to_dump_str[p++] = ' ';
                hex_to_dump_str[p++] = ' ';
                hex_to_dump_str[p++] = ' ';
            }
            hex_to_dump_str[p++] = '|';
            if (k == 0) k = 16;
            for (j = 0; j < 16; j++) {
                if (k > 0) {
                    if (isalnum(d[j])) hex_to_dump_str[p++] = d[j];
                    else hex_to_dump_str[p++] = '.';
                    k--;
                } else hex_to_dump_str[p++] = ' ';
            }
            hex_to_dump_str[p++] = '|';
            print_trail = false;
        }
        if (next_line) {
            hex_to_dump_str[p++] = '\n';
            hex_to_dump_str[p] = '\0';
            next_line = false;
        }
    }
    if (t < s) {
        snprintf(&hex_to_dump_str[p], 7, " [..]\n");
    } else if (hex_to_dump_str[p] != '\n') {
        hex_to_dump_str[p] = '\n';
        hex_to_dump_str[p + 1] = '\0';
    }
    return hex_to_dump_str;
}

static int test_difference(const char *text,
                           const void *expected, size_t expected_len,
                           const void *obtained, size_t obtained_len)
{
    if (expected_len == 0) expected_len = strlen((const char *)expected);
    if (obtained_len == 0) obtained_len = strlen((const char *)obtained);
    if ((expected_len != obtained_len) ||
        (memcmp(expected, obtained, expected_len) != 0)) {
        fprintf(stderr, "%s differ!\n", text);
        fprintf(stderr, "expected\n%s", hex_to_dump(expected, expected_len));
        fprintf(stderr, "obtained\n%s", hex_to_dump(obtained, obtained_len));
        return EINVAL;
    }
    return 0;
}

static int test_buffers(const char *text,
                        struct ntlm_buffer *expected,
                        struct ntlm_buffer *obtained)
{
    return test_difference(text,
                           expected->data, expected->length,
                           obtained->data, obtained->length);
}

static int test_keys(const char *text,
                     struct ntlm_key *expected,
                     struct ntlm_key *obtained)
{
    return test_difference(text,
                           expected->data, expected->length,
                           obtained->data, obtained->length);
}

/* Test Data as per para 4.2 of MS-NLMP */
const char *T_User = "User";
const char *T_UserDom = "Domain";
const char *T_Passwd = "Password";
const char *T_Server_Name = "Server";
const char *T_Workstation = "COMPUTER";
uint8_t T_RandomSessionKey[] = {
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55
};
uint64_t T_time = 0;
uint8_t T_ClientChallenge[] = {
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa
};
uint8_t T_ServerChallenge[] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
};

/* NTLMv1 Auth Test Data */
struct {
    struct ntlm_key ResponseKeyLM;
    struct ntlm_key ResponseKeyNT;
    struct ntlm_key SessionBaseKey;
    uint8_t LMv1Response[24];
    uint8_t NTLMv1Response[24];
    struct ntlm_key KeyExchangeKey;
    struct ntlm_key EncryptedSessionKey1;
    struct ntlm_key EncryptedSessionKey2;
    struct ntlm_key EncryptedSessionKey3;
    uint32_t ChallengeFlags;
    uint8_t ChallengeMessage[0x44];
    uint8_t AuthenticateMessage[0xAC];
} T_NTLMv1 = {
    {
      .data = {
        0xe5, 0x2c, 0xac, 0x67, 0x41, 0x9a, 0x9a, 0x22,
        0x4a, 0x3b, 0x10, 0x8f, 0x3f, 0xa6, 0xcb, 0x6d
      },
      .length = 16
    },
    {
      .data = {
        0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca,
        0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8, 0x52
      },
      .length = 16
    },
    {
      .data = {
        0xd8, 0x72, 0x62, 0xb0, 0xcd, 0xe4, 0xb1, 0xcb,
        0x74, 0x99, 0xbe, 0xcc, 0xcd, 0xf1, 0x07, 0x84
      },
      .length = 16
    },
    {
        0x98, 0xde, 0xf7, 0xb8, 0x7f, 0x88, 0xaa, 0x5d,
        0xaf, 0xe2, 0xdf, 0x77, 0x96, 0x88, 0xa1, 0x72,
        0xde, 0xf1, 0x1c, 0x7d, 0x5c, 0xcd, 0xef, 0x13
    },
    {
        0x67, 0xc4, 0x30, 0x11, 0xf3, 0x02, 0x98, 0xa2,
        0xad, 0x35, 0xec, 0xe6, 0x4f, 0x16, 0x33, 0x1c,
        0x44, 0xbd, 0xbe, 0xd9, 0x27, 0x84, 0x1f, 0x94
    },
    {
      .data = {
        0xb0, 0x9e, 0x37, 0x9f, 0x7f, 0xbe, 0xcb, 0x1e,
        0xaf, 0x0a, 0xfd, 0xcb, 0x03, 0x83, 0xc8, 0xa0
      },
      .length = 16
    },
    {
      .data = {
        0x51, 0x88, 0x22, 0xb1, 0xb3, 0xf3, 0x50, 0xc8,
        0x95, 0x86, 0x82, 0xec, 0xbb, 0x3e, 0x3c, 0xb7
      },
      .length = 16
    },
    {
      .data = {
        0x74, 0x52, 0xca, 0x55, 0xc2, 0x25, 0xa1, 0xca,
        0x04, 0xb4, 0x8f, 0xae, 0x32, 0xcf, 0x56, 0xfc
      },
      .length = 16
    },
    {
      .data = {
        0x4c, 0xd7, 0xbb, 0x57, 0xd6, 0x97, 0xef, 0x9b,
        0x54, 0x9f, 0x02, 0xb8, 0xf9, 0xb3, 0x78, 0x64
      },
      .length = 16
    },
    (
      NTLMSSP_NEGOTIATE_56 | NTLMSSP_NEGOTIATE_KEY_EXCH |
      NTLMSSP_NEGOTIATE_128 | NTLMSSP_NEGOTIATE_VERSION |
      NTLMSSP_TARGET_TYPE_SERVER |
      NTLMSSP_NEGOTIATE_ALWAYS_SIGN | NTLMSSP_NEGOTIATE_NTLM |
      NTLMSSP_NEGOTIATE_SEAL | NTLMSSP_NEGOTIATE_SIGN |
      NTLMSSP_NEGOTIATE_OEM | NTLMSSP_NEGOTIATE_UNICODE
    ),
    {
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0c, 0x00,
        0x38, 0x00, 0x00, 0x00, 0x33, 0x82, 0x02, 0xe2,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x70, 0x17, 0x00, 0x00, 0x00, 0x0f,
        0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00,
        0x65, 0x00, 0x72, 0x00
    },
    {
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x18, 0x00, 0x18, 0x00,
        0x6c, 0x00, 0x00, 0x00, 0x18, 0x00, 0x18, 0x00,
        0x84, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0c, 0x00,
        0x48, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00,
        0x54, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00,
        0x5c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00,
        0x9c, 0x00, 0x00, 0x00, 0x35, 0x82, 0x80, 0xe2,
        0x05, 0x01, 0x28, 0x0a, 0x00, 0x00, 0x00, 0x0f,
        0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00,
        0x69, 0x00, 0x6e, 0x00, 0x55, 0x00, 0x73, 0x00,
        0x65, 0x00, 0x72, 0x00, 0x43, 0x00, 0x4f, 0x00,
        0x4d, 0x00, 0x50, 0x00, 0x55, 0x00, 0x54, 0x00,
        0x45, 0x00, 0x52, 0x00, 0x98, 0xde, 0xf7, 0xb8,
        0x7f, 0x88, 0xaa, 0x5d, 0xaf, 0xe2, 0xdf, 0x77,
        0x96, 0x88, 0xa1, 0x72, 0xde, 0xf1, 0x1c, 0x7d,
        0x5c, 0xcd, 0xef, 0x13, 0x67, 0xc4, 0x30, 0x11,
        0xf3, 0x02, 0x98, 0xa2, 0xad, 0x35, 0xec, 0xe6,
        0x4f, 0x16, 0x33, 0x1c, 0x44, 0xbd, 0xbe, 0xd9,
        0x27, 0x84, 0x1f, 0x94, 0x51, 0x88, 0x22, 0xb1,
        0xb3, 0xf3, 0x50, 0xc8, 0x95, 0x86, 0x82, 0xec,
        0xbb, 0x3e, 0x3c, 0xb7
    }
};

/* NTLMv2 Auth Test Data */
struct {
    uint32_t ChallengeFlags;
    uint8_t TargetInfo[36];
    struct ntlm_key ResponseKeyNT;
    struct ntlm_key SessionBaseKey;
    uint8_t LMv2Response[16];
    uint8_t NTLMv2Response[16];
    struct ntlm_key EncryptedSessionKey;
    uint8_t ChallengeMessage[0x68];
    uint8_t AuthenticateMessage[0xE8];
} T_NTLMv2 = {
    (
      NTLMSSP_NEGOTIATE_56 | NTLMSSP_NEGOTIATE_KEY_EXCH |
      NTLMSSP_NEGOTIATE_128 | NTLMSSP_NEGOTIATE_VERSION |
      NTLMSSP_NEGOTIATE_TARGET_INFO |
      NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
      NTLMSSP_TARGET_TYPE_SERVER |
      NTLMSSP_NEGOTIATE_ALWAYS_SIGN | NTLMSSP_NEGOTIATE_NTLM |
      NTLMSSP_NEGOTIATE_SEAL | NTLMSSP_NEGOTIATE_SIGN |
      NTLMSSP_NEGOTIATE_OEM | NTLMSSP_NEGOTIATE_UNICODE
    ),
    {
      /* MSV_AV_NB_DOMAIN_NAME, 12 "D.o.m.a.i.n." */
      0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f, 0x00,
      0x6d, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e, 0x00,
      /* MSV_AV_NB_COMPUTER_NAME, 12 "S.e.r.v.e.r." */
      0x01, 0x00, 0x0c, 0x00, 0x53, 0x00, 0x65, 0x00,
      0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00,
      /* MSV_AV_EOL, 0 */
      0x00, 0x00, 0x00, 0x00
    },
    {
      .data = {
        0x0c, 0x86, 0x8a, 0x40, 0x3b, 0xfd, 0x7a, 0x93,
        0xa3, 0x00, 0x1e, 0xf2, 0x2e, 0xf0, 0x2e, 0x3f
      },
      .length = 16
    },
    {
      .data = {
        0x8d, 0xe4, 0x0c, 0xca, 0xdb, 0xc1, 0x4a, 0x82,
        0xf1, 0x5c, 0xb0, 0xad, 0x0d, 0xe9, 0x5c, 0xa3
      },
      .length = 16
    },
    {
        0x86, 0xc3, 0x50, 0x97, 0xac, 0x9c, 0xec, 0x10,
        0x25, 0x54, 0x76, 0x4a, 0x57, 0xcc, 0xcc, 0x19
    },
    {
        0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96,
        0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef, 0x6a, 0x1c
    },
    {
      .data = {
        0xc5, 0xda, 0xd2, 0x54, 0x4f, 0xc9, 0x79, 0x90,
        0x94, 0xce, 0x1c, 0xe9, 0x0b, 0xc9, 0xd0, 0x3e
      },
      .length = 16
    },
    {
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0c, 0x00,
        0x38, 0x00, 0x00, 0x00, 0x33, 0x82, 0x8a, 0xe2,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x24, 0x00, 0x24, 0x00, 0x44, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x70, 0x17, 0x00, 0x00, 0x00, 0x0f,
        0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00,
        0x65, 0x00, 0x72, 0x00, 0x02, 0x00, 0x0c, 0x00,
        0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00,
        0x69, 0x00, 0x6e, 0x00, 0x01, 0x00, 0x0c, 0x00,
        0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00,
        0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00
    },
    {
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x18, 0x00, 0x18, 0x00,
        0x6c, 0x00, 0x00, 0x00, 0x54, 0x00, 0x54, 0x00,
        0x84, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0c, 0x00,
        0x48, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00,
        0x54, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00,
        0x5c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00,
        0xd8, 0x00, 0x00, 0x00, 0x35, 0x82, 0x88, 0xe2,
        0x05, 0x01, 0x28, 0x0a, 0x00, 0x00, 0x00, 0x0f,
        0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00,
        0x69, 0x00, 0x6e, 0x00, 0x55, 0x00, 0x73, 0x00,
        0x65, 0x00, 0x72, 0x00, 0x43, 0x00, 0x4f, 0x00,
        0x4d, 0x00, 0x50, 0x00, 0x55, 0x00, 0x54, 0x00,
        0x45, 0x00, 0x52, 0x00, 0x86, 0xc3, 0x50, 0x97,
        0xac, 0x9c, 0xec, 0x10, 0x25, 0x54, 0x76, 0x4a,
        0x57, 0xcc, 0xcc, 0x19, 0xaa, 0xaa, 0xaa, 0xaa,
        0xaa, 0xaa, 0xaa, 0xaa, 0x68, 0xcd, 0x0a, 0xb8,
        0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b,
        0xeb, 0xef, 0x6a, 0x1c, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xaa, 0xaa, 0xaa, 0xaa,
        0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f, 0x00,
        0x6d, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e, 0x00,
        0x01, 0x00, 0x0c, 0x00, 0x53, 0x00, 0x65, 0x00,
        0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc5, 0xda, 0xd2, 0x54, 0x4f, 0xc9, 0x79, 0x90,
        0x94, 0xce, 0x1c, 0xe9, 0x0b, 0xc9, 0xd0, 0x3e
    }
};

/* NTLMv2 Auth with Channel Bindings Test Data */
struct {
    uint32_t ChallengeFlags;
    const char *User;
    const char *Password;
    const char *Domain;
    const char *Workstation;
    const char *Server;
    const char *DnsDomain;
    const char *DnsServer;
    const char *Forest;
    uint64_t ServerTime;
    uint8_t ServerChallenge[8];
    struct ntlm_key NTLMHash;
    uint8_t TargetInfo[0xb6];
    uint8_t ChallengeMessage[0xfe];
    uint8_t AuthenticateMessage[0x228];
    uint8_t MIC[16];
    uint8_t CBSum[16];
} T_NTLMv2_CBT = {
    (
      NTLMSSP_NEGOTIATE_56 |
      NTLMSSP_NEGOTIATE_128 |
      NTLMSSP_NEGOTIATE_VERSION |
      NTLMSSP_NEGOTIATE_TARGET_INFO |
      NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
      NTLMSSP_TARGET_TYPE_DOMAIN |
      NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
      NTLMSSP_NEGOTIATE_NTLM |
      NTLMSSP_REQUEST_TARGET |
      NTLMSSP_NEGOTIATE_UNICODE
    ),
    "Administrator",
    "P@ssw0rd",
    "WS2008R2",
    "WIN7-2-PC",
    "DC-WS2008R2",
    "ws2008r2.local",
    "DC-ws2008r2.ws2008r2.local",
    "ws2008r2.local",
    0x01cdde0bc33fe77b,
    { 0xa2, 0xc5, 0xe8, 0xca, 0x30, 0x84, 0xaa, 0x72 },
    {
      .data = {
        0xe1, 0x9c, 0xcf, 0x75, 0xee, 0x54, 0xe0, 0x6b,
        0x06, 0xa5, 0x90, 0x7a, 0xf1, 0x3c, 0xef, 0x42
      },
      .length = 16
    },
    {
        0x02, 0x00, 0x10, 0x00, 0x57, 0x00, 0x53, 0x00,
        0x32, 0x00, 0x30, 0x00, 0x30, 0x00, 0x38, 0x00,
        0x52, 0x00, 0x32, 0x00, 0x01, 0x00, 0x16, 0x00,
        0x44, 0x00, 0x43, 0x00, 0x2d, 0x00, 0x57, 0x00,
        0x53, 0x00, 0x32, 0x00, 0x30, 0x00, 0x30, 0x00,
        0x38, 0x00, 0x52, 0x00, 0x32, 0x00, 0x04, 0x00,
        0x1c, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x03, 0x00,
        0x34, 0x00, 0x44, 0x00, 0x43, 0x00, 0x2d, 0x00,
        0x77, 0x00, 0x73, 0x00, 0x32, 0x00, 0x30, 0x00,
        0x30, 0x00, 0x38, 0x00, 0x72, 0x00, 0x32, 0x00,
        0x2e, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x05, 0x00,
        0x1c, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x07, 0x00,
        0x08, 0x00, 0x7b, 0xe7, 0x3f, 0xc3, 0x0b, 0xde,
        0xcd, 0x01, 0x00, 0x00, 0x00, 0x00
    },
    {
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00,
        0x38, 0x00, 0x00, 0x00, 0x05, 0x82, 0x89, 0xa2,
        0xa2, 0xc5, 0xe8, 0xca, 0x30, 0x84, 0xaa, 0x72,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xb6, 0x00, 0xb6, 0x00, 0x48, 0x00, 0x00, 0x00,
        0x06, 0x01, 0xb0, 0x1d, 0x00, 0x00, 0x00, 0x0f,
        0x57, 0x00, 0x53, 0x00, 0x32, 0x00, 0x30, 0x00,
        0x30, 0x00, 0x38, 0x00, 0x52, 0x00, 0x32, 0x00,
        0x02, 0x00, 0x10, 0x00, 0x57, 0x00, 0x53, 0x00,
        0x32, 0x00, 0x30, 0x00, 0x30, 0x00, 0x38, 0x00,
        0x52, 0x00, 0x32, 0x00, 0x01, 0x00, 0x16, 0x00,
        0x44, 0x00, 0x43, 0x00, 0x2d, 0x00, 0x57, 0x00,
        0x53, 0x00, 0x32, 0x00, 0x30, 0x00, 0x30, 0x00,
        0x38, 0x00, 0x52, 0x00, 0x32, 0x00, 0x04, 0x00,
        0x1c, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x03, 0x00,
        0x34, 0x00, 0x44, 0x00, 0x43, 0x00, 0x2d, 0x00,
        0x77, 0x00, 0x73, 0x00, 0x32, 0x00, 0x30, 0x00,
        0x30, 0x00, 0x38, 0x00, 0x72, 0x00, 0x32, 0x00,
        0x2e, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x05, 0x00,
        0x1c, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x07, 0x00,
        0x08, 0x00, 0x7b, 0xe7, 0x3f, 0xc3, 0x0b, 0xde,
        0xcd, 0x01, 0x00, 0x00, 0x00, 0x00
    },
    {
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x18, 0x00, 0x18, 0x00,
        0x94, 0x00, 0x00, 0x00, 0x7c, 0x01, 0x7c, 0x01,
        0xac, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00,
        0x58, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x1a, 0x00,
        0x68, 0x00, 0x00, 0x00, 0x12, 0x00, 0x12, 0x00,
        0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x28, 0x02, 0x00, 0x00, 0x05, 0x82, 0x88, 0xa2,
        0x06, 0x01, 0xb0, 0x1d, 0x00, 0x00, 0x00, 0x0f,
        0xf0, 0x54, 0xa5, 0x42, 0xb0, 0x90, 0xb6, 0x6c,
        0x1f, 0xea, 0x1a, 0x2c, 0xc8, 0x2e, 0x93, 0x0b,
        0x57, 0x00, 0x53, 0x00, 0x32, 0x00, 0x30, 0x00,
        0x30, 0x00, 0x38, 0x00, 0x52, 0x00, 0x32, 0x00,
        0x41, 0x00, 0x64, 0x00, 0x6d, 0x00, 0x69, 0x00,
        0x6e, 0x00, 0x69, 0x00, 0x73, 0x00, 0x74, 0x00,
        0x72, 0x00, 0x61, 0x00, 0x74, 0x00, 0x6f, 0x00,
        0x72, 0x00, 0x57, 0x00, 0x49, 0x00, 0x4e, 0x00,
        0x37, 0x00, 0x2d, 0x00, 0x32, 0x00, 0x2d, 0x00,
        0x50, 0x00, 0x43, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x5a, 0x6a, 0x21, 0xae,
        0x1a, 0x44, 0xc0, 0x44, 0x69, 0x3e, 0xee, 0x59,
        0xfc, 0x5d, 0x81, 0xe0, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x7b, 0xe7, 0x3f, 0xc3,
        0x0b, 0xde, 0xcd, 0x01, 0x27, 0xfc, 0x11, 0x80,
        0x82, 0xc2, 0xfb, 0xdd, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x10, 0x00, 0x57, 0x00, 0x53, 0x00,
        0x32, 0x00, 0x30, 0x00, 0x30, 0x00, 0x38, 0x00,
        0x52, 0x00, 0x32, 0x00, 0x01, 0x00, 0x16, 0x00,
        0x44, 0x00, 0x43, 0x00, 0x2d, 0x00, 0x57, 0x00,
        0x53, 0x00, 0x32, 0x00, 0x30, 0x00, 0x30, 0x00,
        0x38, 0x00, 0x52, 0x00, 0x32, 0x00, 0x04, 0x00,
        0x1c, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x03, 0x00,
        0x34, 0x00, 0x44, 0x00, 0x43, 0x00, 0x2d, 0x00,
        0x77, 0x00, 0x73, 0x00, 0x32, 0x00, 0x30, 0x00,
        0x30, 0x00, 0x38, 0x00, 0x72, 0x00, 0x32, 0x00,
        0x2e, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x05, 0x00,
        0x1c, 0x00, 0x77, 0x00, 0x73, 0x00, 0x32, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x38, 0x00, 0x72, 0x00,
        0x32, 0x00, 0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00,
        0x63, 0x00, 0x61, 0x00, 0x6c, 0x00, 0x07, 0x00,
        0x08, 0x00, 0x7b, 0xe7, 0x3f, 0xc3, 0x0b, 0xde,
        0xcd, 0x01, 0x06, 0x00, 0x04, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x08, 0x00, 0x30, 0x00, 0x30, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x4d, 0x6b,
        0x0d, 0x27, 0x54, 0x10, 0x22, 0xf5, 0xff, 0xa6,
        0x73, 0xda, 0x2b, 0xfc, 0xfd, 0xf1, 0x94, 0x2f,
        0x25, 0x7b, 0xe1, 0x1a, 0x49, 0xc9, 0x54, 0x19,
        0x7a, 0xca, 0x8a, 0xaf, 0x2e, 0xaf, 0x0a, 0x00,
        0x10, 0x00, 0x65, 0x86, 0xe9, 0x9d, 0x81, 0xc2,
        0xfc, 0x98, 0x4e, 0x47, 0x17, 0x2f, 0xd4, 0xdd,
        0x03, 0x10, 0x09, 0x00, 0x3e, 0x00, 0x48, 0x00,
        0x54, 0x00, 0x54, 0x00, 0x50, 0x00, 0x2f, 0x00,
        0x64, 0x00, 0x63, 0x00, 0x2d, 0x00, 0x77, 0x00,
        0x73, 0x00, 0x32, 0x00, 0x30, 0x00, 0x30, 0x00,
        0x38, 0x00, 0x72, 0x00, 0x32, 0x00, 0x2e, 0x00,
        0x77, 0x00, 0x73, 0x00, 0x32, 0x00, 0x30, 0x00,
        0x30, 0x00, 0x38, 0x00, 0x72, 0x00, 0x32, 0x00,
        0x2e, 0x00, 0x6c, 0x00, 0x6f, 0x00, 0x63, 0x00,
        0x61, 0x00, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    },
    {
        0xf0, 0x54, 0xa5, 0x42, 0xb0, 0x90, 0xb6, 0x6c,
        0x1f, 0xea, 0x1a, 0x2c, 0xc8, 0x2e, 0x93, 0x0b
    },
    {
        0x65, 0x86, 0xE9, 0x9D, 0x81, 0xC2, 0xFC, 0x98,
        0x4E, 0x47, 0x17, 0x2F, 0xD4, 0xDD, 0x03, 0x10
    },
};

struct t_gsswrapex_data {
    uint32_t flags;
    struct ntlm_buffer Plaintext;
    struct ntlm_key KeyExchangeKey;
    struct ntlm_key ClientSealKey;
    struct ntlm_key ClientSignKey;
    struct ntlm_buffer Ciphertext;
    struct ntlm_buffer Signature;
};

/* Basic GSS_WrapEx V1 Test Data */

uint8_t T_GSSWRAPv1noESS_Plaintext_data[18] = {
    0x50, 0x00, 0x6c, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e,
    0x00, 0x74, 0x00, 0x65, 0x00, 0x78, 0x00, 0x74, 0x00
};
uint8_t T_GSSWRAPv1noESS_Ciphertext_data[18] = {
    0x56, 0xfe, 0x04, 0xd8, 0x61, 0xf9, 0x31, 0x9a, 0xf0,
    0xd7, 0x23, 0x8a, 0x2e, 0x3b, 0x4d, 0x45, 0x7f, 0xb8
};
uint8_t T_GSSWRAPv1noESS_Signature_data[16] = {
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x09, 0xdc, 0xd1, 0xdf, 0x2e, 0x45, 0x9d, 0x36
};

struct t_gsswrapex_data T_GSSWRAPv1noESS = {
    (
      NTLMSSP_NEGOTIATE_56 |
      NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL
    ),
    {
      .data = T_GSSWRAPv1noESS_Plaintext_data,
      .length = sizeof(T_GSSWRAPv1noESS_Plaintext_data)
    },
    {
      .data = {
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55
      },
      .length = 16
    },
    {
      .data = { 0 },
      .length = 0
    },
    {
      .data = { 0 },
      .length = 0
    },
    {
      .data = T_GSSWRAPv1noESS_Ciphertext_data,
      .length = sizeof(T_GSSWRAPv1noESS_Ciphertext_data)
    },
    {
      .data = T_GSSWRAPv1noESS_Signature_data,
      .length = sizeof(T_GSSWRAPv1noESS_Signature_data)
    },
};

/* GSS_WrapEx V1 Extended Session Security Test Data */

uint8_t T_GSSWRAPEXv1_Plaintext_data[18] = {
    0x50, 0x00, 0x6c, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e,
    0x00, 0x74, 0x00, 0x65, 0x00, 0x78, 0x00, 0x74, 0x00
};
uint8_t T_GSSWRAPEXv1_Ciphertext_data[18] = {
    0xa0, 0x23, 0x72, 0xf6, 0x53, 0x02, 0x73, 0xf3, 0xaa,
    0x1e, 0xb9, 0x01, 0x90, 0xce, 0x52, 0x00, 0xc9, 0x9d
};
uint8_t T_GSSWRAPEXv1_Signature_data[16] = {
    0x01, 0x00, 0x00, 0x00, 0xff, 0x2a, 0xeb, 0x52,
    0xf6, 0x81, 0x79, 0x3a, 0x00, 0x00, 0x00, 0x00
};

struct t_gsswrapex_data T_GSSWRAPEXv1 = {
    (
      NTLMSSP_NEGOTIATE_56 |
      NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL |
      NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
    ),
    {
      .data = T_GSSWRAPEXv1_Plaintext_data,
      .length = sizeof(T_GSSWRAPEXv1_Plaintext_data)
    },
    {
      .data = {
        0xeb, 0x93, 0x42, 0x9a, 0x8b, 0xd9, 0x52, 0xf8,
        0xb8, 0x9c, 0x55, 0xb8, 0x7f, 0x47, 0x5e, 0xdc
      },
      .length = 16
    },
    {
      .data = {
        0x04, 0xdd, 0x7f, 0x01, 0x4d, 0x85, 0x04, 0xd2,
        0x65, 0xa2, 0x5c, 0xc8, 0x6a, 0x3a, 0x7c, 0x06
      },
      .length = 16
    },
    {
      .data = {
        0x60, 0xe7, 0x99, 0xbe, 0x5c, 0x72, 0xfc, 0x92,
        0x92, 0x2a, 0xe8, 0xeb, 0xe9, 0x61, 0xfb, 0x8d
      },
      .length = 16
    },
    {
      .data = T_GSSWRAPEXv1_Ciphertext_data,
      .length = sizeof(T_GSSWRAPEXv1_Ciphertext_data)
    },
    {
      .data = T_GSSWRAPEXv1_Signature_data,
      .length = sizeof(T_GSSWRAPEXv1_Signature_data)
    },
};

/* GSS_WrapEx V2 Test Data */

uint8_t T_GSSWRAPEXv2_Plaintext_data[18] = {
    0x50, 0x00, 0x6c, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e,
    0x00, 0x74, 0x00, 0x65, 0x00, 0x78, 0x00, 0x74, 0x00
};
uint8_t T_GSSWRAPEXv2_Ciphertext_data[18] = {
    0x54, 0xe5, 0x01, 0x65, 0xbf, 0x19, 0x36, 0xdc, 0x99,
    0x60, 0x20, 0xc1, 0x81, 0x1b, 0x0f, 0x06, 0xfb, 0x5f
};
uint8_t T_GSSWRAPEXv2_Signature_data[16] = {
    0x01, 0x00, 0x00, 0x00, 0x7f, 0xb3, 0x8e, 0xc5,
    0xc5, 0x5d, 0x49, 0x76, 0x00, 0x00, 0x00, 0x00
};

struct t_gsswrapex_data T_GSSWRAPEXv2 = {
    (
      NTLMSSP_NEGOTIATE_56 | NTLMSSP_NEGOTIATE_128 |
      NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL |
      NTLMSSP_NEGOTIATE_KEY_EXCH | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
    ),
    {
      .data = T_GSSWRAPEXv2_Plaintext_data,
      .length = sizeof(T_GSSWRAPEXv2_Plaintext_data)
    },
    {
      .data = {
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55
    },
      .length = 16
    },
    {
      .data = {
        0x59, 0xf6, 0x00, 0x97, 0x3c, 0xc4, 0x96, 0x0a,
        0x25, 0x48, 0x0a, 0x7c, 0x19, 0x6e, 0x4c, 0x58
      },
      .length = 16
    },
    {
      .data = {
        0x47, 0x88, 0xdc, 0x86, 0x1b, 0x47, 0x82, 0xf3,
        0x5d, 0x43, 0xfd, 0x98, 0xfe, 0x1a, 0x2d, 0x39
      },
      .length = 16
    },
    {
      .data = T_GSSWRAPEXv2_Ciphertext_data,
      .length = sizeof(T_GSSWRAPEXv2_Ciphertext_data)
    },
    {
      .data = T_GSSWRAPEXv2_Signature_data,
      .length = sizeof(T_GSSWRAPEXv2_Signature_data)
    },
};

int test_LMOWFv1(struct ntlm_ctx *ctx)
{
    struct ntlm_key result = { .length = 16 };
    int ret;

    ret = LMOWFv1(T_Passwd, &result);
    if (ret) return ret;

    return test_keys("results", &T_NTLMv1.ResponseKeyLM, &result);
}

int test_NTOWFv1(struct ntlm_ctx *ctx)
{
    struct ntlm_key result = { .length = 16 };
    int ret;

    ret = NTOWFv1(T_Passwd, &result);
    if (ret) return ret;

    return test_keys("results", &T_NTLMv1.ResponseKeyNT, &result);
}

int test_SessionBaseKeyV1(struct ntlm_ctx *ctx)
{
    struct ntlm_key session_base_key = { .length = 16 };
    int ret;

    ret = ntlm_session_base_key(&T_NTLMv1.ResponseKeyNT, &session_base_key);
    if (ret) return ret;

    return test_keys("results",
                        &T_NTLMv1.SessionBaseKey, &session_base_key);
}

int test_LMResponseV1(struct ntlm_ctx *ctx)
{
    uint8_t buf[24];
    struct ntlm_buffer result = { buf, 24 };
    int ret;

    ret = ntlm_compute_lm_response(&T_NTLMv1.ResponseKeyLM, false,
                                   T_ServerChallenge, T_ClientChallenge,
                                   &result);
    if (ret) return ret;

    return test_difference("results",
                           T_NTLMv1.LMv1Response,
                           sizeof(T_NTLMv1.LMv1Response),
                           result.data, result.length);
}

int test_NTResponseV1(struct ntlm_ctx *ctx)
{
    uint8_t buf[24];
    struct ntlm_buffer result = { buf, 24 };
    int ret;

    ret = ntlm_compute_nt_response(&T_NTLMv1.ResponseKeyNT, false,
                                   T_ServerChallenge, T_ClientChallenge,
                                   &result);
    if (ret) return ret;

    return test_difference("results",
                           T_NTLMv1.NTLMv1Response,
                           sizeof(T_NTLMv1.NTLMv1Response),
                           result.data, result.length);
}

int test_LM_KeyExchangeKey(struct ntlm_ctx *ctx)
{
    struct ntlm_key result = { .length = 16 };
    struct ntlm_buffer lm_response = {
        .data = T_NTLMv1.LMv1Response,
        .length = sizeof(T_NTLMv1.LMv1Response)
    };
    int ret;

    ret = KXKEY(ctx, false, true, false, T_ServerChallenge,
                &T_NTLMv1.ResponseKeyLM, &T_NTLMv1.SessionBaseKey,
                &lm_response, &result);
    if (ret) return ret;

    return test_keys("results", &T_NTLMv1.KeyExchangeKey, &result);
}

int test_NTOWFv2(struct ntlm_ctx *ctx)
{
    struct ntlm_key nt_hash = { .length = 16 };
    struct ntlm_key result = { .length = 16 };
    int ret;

    ret = NTOWFv1(T_Passwd, &nt_hash);
    if (ret) return ret;

    ret = NTOWFv2(ctx, &nt_hash, T_User, T_UserDom, &result);
    if (ret) return ret;

    return test_keys("results", &T_NTLMv2.ResponseKeyNT, &result);
}

int test_NTOWFv2_long(struct ntlm_ctx *ctx)
{
    struct ntlm_key nt_hash = { .length = 16 };
    struct ntlm_key result = { .length = 16 };
    char user[700];
    int ret;

    ret = NTOWFv1(T_Passwd, &nt_hash);
    if (ret) return ret;

    /* a user name whose upcased form overflows the internal buffer must
     * be rejected rather than writing past it */
    memset(user, 'a', sizeof(user) - 1);
    user[sizeof(user) - 1] = '\0';

    ret = NTOWFv2(ctx, &nt_hash, user, T_UserDom, &result);
    if (ret == 0) {
        fprintf(stderr, "NTOWFv2 accepted an over-long user name\n");
        return EINVAL;
    }

    return 0;
}

int test_LMResponseV2(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer result;
    int ret;

    ret = ntlmv2_compute_lm_response(&T_NTLMv2.ResponseKeyNT,
                                     T_ServerChallenge, T_ClientChallenge,
                                     &result);
    if (ret) return ret;

    ret = test_difference("results",
                          T_NTLMv2.LMv2Response,
                          sizeof(T_NTLMv2.LMv2Response),
                          result.data,
                          sizeof(T_NTLMv2.LMv2Response));

    free(result.data);
    return ret;
}

int test_NTResponseV2(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer target_info = { T_NTLMv2.TargetInfo, 36 };
    struct ntlm_buffer result;
    int ret;

    ret = ntlmv2_compute_nt_response(&T_NTLMv2.ResponseKeyNT,
                                     T_ServerChallenge, T_ClientChallenge,
                                     T_time, &target_info, &result);
    if (ret) return ret;

    ret = test_difference("results",
                          T_NTLMv2.NTLMv2Response,
                          sizeof(T_NTLMv2.NTLMv2Response),
                          result.data,
                          sizeof(T_NTLMv2.NTLMv2Response));

    free(result.data);
    return ret;
}

int test_SessionBaseKeyV2(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer nt_response = { T_NTLMv2.NTLMv2Response, 16 };
    struct ntlm_key session_base_key = { .length = 16 };
    int ret;

    ret = ntlmv2_session_base_key(&T_NTLMv2.ResponseKeyNT,
                                  &nt_response, &session_base_key);
    if (ret) return ret;

    return test_keys("results", &T_NTLMv2.SessionBaseKey, &session_base_key);
}

/* A peer that authenticates with a valid LMv2 response but a short NT
 * response used to make gssntlm_srv_auth() read the NTv2 proof past the
 * end of the (short) NT response buffer. */
int test_ShortNTResponseV2(struct ntlm_ctx *ctx)
{
    struct gssntlm_ctx gctx = { 0 };
    struct gssntlm_cred cred = { 0 };
    struct ntlm_key nt_hash = { .length = 16 };
    struct ntlm_key ntlmv2_key = { .length = 16 };
    struct ntlm_key kxkey = { .length = 16 };
    struct ntlm_buffer lm_chal_resp = { 0 };
    uint8_t nt_buf[4] = { 0 };
    struct ntlm_buffer nt_chal_resp = { nt_buf, sizeof(nt_buf) };
    uint8_t client_chal[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint32_t retmaj, retmin;
    int ret;

    gctx.ntlm = ctx;
    gctx.role = GSSNTLM_SERVER;
    gssntlm_required_security(1, &gctx); /* enables LM + NTLM */
    memset(gctx.server_chal, 0x42, 8);

    ret = NTOWFv1(T_Passwd, &nt_hash);
    if (ret) return ret;

    cred.type = GSSNTLM_CRED_USER;
    cred.cred.user.user.type = GSSNTLM_NAME_USER;
    cred.cred.user.user.data.user.name = discard_const(T_User);
    cred.cred.user.user.data.user.domain = discard_const(T_UserDom);
    cred.cred.user.nt_hash = nt_hash;

    /* a valid LMv2 response, as a client knowing the password would send */
    ret = NTOWFv2(ctx, &nt_hash, T_User, T_UserDom, &ntlmv2_key);
    if (ret) return ret;
    ret = ntlmv2_compute_lm_response(&ntlmv2_key, gctx.server_chal,
                                     client_chal, &lm_chal_resp);
    if (ret) return ret;

    retmaj = gssntlm_srv_auth(&retmin, &gctx, &cred,
                              &nt_chal_resp, &lm_chal_resp, &kxkey);

    free(lm_chal_resp.data);

    /* the short NT response must be rejected, not accepted or read OOB */
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "short NT response was accepted!\n");
        return EINVAL;
    }

    return 0;
}

int test_EncryptedSessionKey(struct ntlm_ctx *ctx,
                             struct ntlm_key *key_exchange_key,
                             struct ntlm_key *encrypted_session_key)
{
    struct ntlm_key exported_session_key = { .length = 16 };
    struct ntlm_key encrypted_random_session_key = { .length = 16 };
    int ret;

    memcpy(exported_session_key.data, T_RandomSessionKey, 16);

    ret = ntlm_encrypted_session_key(key_exchange_key,
                                     &exported_session_key,
                                     &encrypted_random_session_key);
    if (ret) return ret;

    return test_keys("results", encrypted_session_key,
                                &encrypted_random_session_key);
}

int test_EncryptedSessionKey1(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer lm_response = { T_NTLMv1.LMv1Response, 24 };
    struct ntlm_key key_exchnage_key = { .length = 16 };
    int ret;

    ret = KXKEY(ctx, false, false, false, T_ServerChallenge,
                &T_NTLMv1.ResponseKeyLM, &T_NTLMv1.SessionBaseKey,
                &lm_response, &key_exchnage_key);
    if (ret) return ret;

    return test_EncryptedSessionKey(ctx, &key_exchnage_key,
                                    &T_NTLMv1.EncryptedSessionKey1);
}

int test_EncryptedSessionKey2(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer lm_response = { T_NTLMv1.LMv1Response, 24 };
    struct ntlm_key key_exchnage_key = { .length = 16 };
    int ret;

    ret = KXKEY(ctx, false, false, true, T_ServerChallenge,
                &T_NTLMv1.ResponseKeyLM, &T_NTLMv1.SessionBaseKey,
                &lm_response, &key_exchnage_key);
    if (ret) return ret;

    return test_EncryptedSessionKey(ctx, &key_exchnage_key,
                                    &T_NTLMv1.EncryptedSessionKey2);
}

int test_EncryptedSessionKey3(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer lm_response = { T_NTLMv1.LMv1Response, 24 };
    struct ntlm_key key_exchnage_key = { .length = 16 };
    int ret;

    ret = KXKEY(ctx, false, true, false, T_ServerChallenge,
                &T_NTLMv1.ResponseKeyLM, &T_NTLMv1.SessionBaseKey,
                &lm_response, &key_exchnage_key);
    if (ret) return ret;

    return test_EncryptedSessionKey(ctx, &key_exchnage_key,
                                    &T_NTLMv1.EncryptedSessionKey3);
}

int test_DecodeChallengeMessageV1(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer chal_msg = { T_NTLMv1.ChallengeMessage, 0x68 };
    uint32_t type;
    uint32_t flags;
    char *target_name = NULL;
    uint8_t chal[8];
    struct ntlm_buffer challenge = { chal, 8 };
    int err;
    int ret;

    ret = ntlm_decode_msg_type(ctx, &chal_msg, &type);
    if (ret) return ret;
    if (type != 2) return EINVAL;

    ret = ntlm_decode_chal_msg(ctx, &chal_msg, &flags, &target_name,
                               &challenge, NULL);
    if (ret) return ret;

    err = test_difference("flags", &T_NTLMv1.ChallengeFlags, 4, &flags, 4);
    if (err) ret = err;

    err = test_difference("Target Names", T_Server_Name, 0, target_name, 0);
    if (err) ret = err;

    err = test_difference("Challenges", T_ServerChallenge, 8, chal, 8);
    if (err) ret = err;

    free(target_name);
    return ret;
}

int test_EncodeChallengeMessageV1(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer challenge = { T_ServerChallenge, 8 };
    struct ntlm_buffer message = { 0 };
    int ret;

    ret = ntlm_encode_chal_msg(ctx, T_NTLMv1.ChallengeFlags, T_Server_Name,
                               &challenge, NULL, &message);
    if (ret) return ret;

    ret = test_difference("Challenge Messages",
                          T_NTLMv1.ChallengeMessage,
                          sizeof(T_NTLMv1.ChallengeMessage),
                          message.data, message.length);
    free(message.data);
    return ret;
}

int test_DecodeChallengeMessageV2(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer chal_msg = { T_NTLMv2.ChallengeMessage,
                                    sizeof(T_NTLMv2.ChallengeMessage) };
    uint32_t type;
    uint32_t flags;
    char *target_name = NULL;
    uint8_t chal[8];
    struct ntlm_buffer challenge = { chal, 8 };
    struct ntlm_buffer target_info = { 0 };
    int err;
    int ret;

    ret = ntlm_decode_msg_type(ctx, &chal_msg, &type);
    if (ret) return ret;
    if (type != 2) return EINVAL;

    ret = ntlm_decode_chal_msg(ctx, &chal_msg, &flags, &target_name,
                               &challenge, &target_info);
    if (ret) return ret;

    err = test_difference("flags", &T_NTLMv2.ChallengeFlags, 4, &flags, 4);
    if (err) ret = err;

    err = test_difference("Target Names", T_Server_Name, 0, target_name, 0);
    if (err) ret = err;

    err = test_difference("Challenges", T_ServerChallenge, 8, chal, 8);
    if (err) ret = err;

    err = test_difference("Target Infos",
                          T_NTLMv2.TargetInfo, 36,
                          target_info.data, target_info.length);
    if (err) ret = err;

    free(target_name);
    free(target_info.data);
    return ret;
}

int test_EncodeChallengeMessageV2(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer challenge = { T_ServerChallenge, 8 };
    struct ntlm_buffer target_info = { T_NTLMv2.TargetInfo, 36 };
    struct ntlm_buffer message = { 0 };
    int ret;

    ret = ntlm_encode_chal_msg(ctx, T_NTLMv2.ChallengeFlags, T_Server_Name,
                               &challenge, &target_info, &message);
    if (ret) return ret;

    ret = test_difference("Challenge Messages",
                          T_NTLMv2.ChallengeMessage,
                          sizeof(T_NTLMv2.ChallengeMessage),
                          message.data, message.length);
    free(message.data);
    return ret;
}

int test_DecodeAuthenticateMessageV2(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer auth_msg = { T_NTLMv2.AuthenticateMessage, 0xE8 };
    uint32_t type;
    struct ntlm_buffer lm_chalresp = { 0 };
    struct ntlm_buffer nt_chalresp = { 0 };
    char *dom = NULL;
    char *usr = NULL;
    char *wks = NULL;
    struct ntlm_buffer enc_sess_key = { 0 };
    int err;
    int ret;

    ret = ntlm_decode_msg_type(ctx, &auth_msg, &type);
    if (ret) return ret;
    if (type != 3) return EINVAL;

    ret = ntlm_decode_auth_msg(ctx, &auth_msg, T_NTLMv2.ChallengeFlags,
                               &lm_chalresp, &nt_chalresp,
                               &dom, &usr, &wks,
                               &enc_sess_key, NULL, NULL);
    if (ret) return ret;

    if (lm_chalresp.length != 24) {
        fprintf(stderr, "Expected a 24 bytes long LM Challenge\n");
        fprintf(stderr, "Obtained %s",
                        hex_to_dump(lm_chalresp.data, lm_chalresp.length));
        ret = EINVAL;
    } else {
        err = test_difference("LM Challenges",
                              T_NTLMv2.LMv2Response,
                              sizeof(T_NTLMv2.LMv2Response),
                              lm_chalresp.data,
                              sizeof(T_NTLMv2.LMv2Response));
        if (err) ret = err;
    }

    if (nt_chalresp.length != 84) {
        fprintf(stderr, "Expected a 84 bytes long NT Challenge\n");
        fprintf(stderr, "Obtained %s",
                        hex_to_dump(nt_chalresp.data, nt_chalresp.length));
        ret = EINVAL;
    } else {
        err = test_difference("NT Challenges",
                              T_NTLMv2.NTLMv2Response,
                              sizeof(T_NTLMv2.LMv2Response),
                              nt_chalresp.data,
                              sizeof(T_NTLMv2.LMv2Response));
        if (err) ret = err;
    }

    err = test_difference("Domain Names", T_UserDom, 0, dom, 0);
    if (err) ret = err;

    err = test_difference("User Names", T_User, 0, usr, 0);
    if (err) ret = err;

    err = test_difference("Workstation Names", T_Workstation, 0, wks, 0);
    if (err) ret = err;

    err = test_difference("EncryptedSessionKey",
                          T_NTLMv2.EncryptedSessionKey.data,
                          T_NTLMv2.EncryptedSessionKey.length,
                          enc_sess_key.data,
                          enc_sess_key.length);
    if (err) ret = err;

    free(lm_chalresp.data);
    free(nt_chalresp.data);
    free(dom);
    free(usr);
    free(wks);
    free(enc_sess_key.data);
    return ret;
}

int test_EncodeAuthenticateMessageV2(struct ntlm_ctx *ctx)
{
    int ret = 0;






    return ret;
}

int test_DecodeChallengeMessageV2CBT(struct ntlm_ctx *ctx)

{
    struct ntlm_buffer chal_msg = { T_NTLMv2_CBT.ChallengeMessage,
                                    sizeof(T_NTLMv2_CBT.ChallengeMessage) };
    uint32_t type;
    uint32_t flags;
    char *target_name = NULL;
    uint8_t chal[8];
    struct ntlm_buffer challenge = { chal, 8 };
    struct ntlm_buffer target_info = { 0 };
    int err;
    int ret;

    ret = ntlm_decode_msg_type(ctx, &chal_msg, &type);
    if (ret) return ret;
    if (type != 2) return EINVAL;

    ret = ntlm_decode_chal_msg(ctx, &chal_msg, &flags, &target_name,
                               &challenge, &target_info);
    if (ret) return ret;

    err = test_difference("flags",
                          &T_NTLMv2_CBT.ChallengeFlags, 4,
                          &flags, 4);
    if (err) ret = err;

    err = test_difference("Target Names",
                          T_NTLMv2_CBT.Domain, 0, target_name, 0);
    if (err) ret = err;

    err = test_difference("Challenges",
                          T_NTLMv2_CBT.ServerChallenge,
                          sizeof(T_NTLMv2_CBT.ServerChallenge),
                          chal, 8);
    if (err) ret = err;

    err = test_difference("Target Infos",
                          T_NTLMv2_CBT.TargetInfo,
                          sizeof(T_NTLMv2_CBT.TargetInfo),
                          target_info.data, target_info.length);
    if (err) ret = err;

    free(target_name);
    free(target_info.data);
    return ret;
}

int test_EncodeChallengeMessageV2CBT(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer challenge = { T_NTLMv2_CBT.ServerChallenge, 8 };
    struct ntlm_buffer target_info = { T_NTLMv2_CBT.TargetInfo,
                                       sizeof(T_NTLMv2_CBT.TargetInfo) };
    struct ntlm_buffer message = { 0 };
    int ret;

    ret = ntlm_encode_chal_msg(ctx, T_NTLMv2_CBT.ChallengeFlags,
                               T_NTLMv2_CBT.Domain, &challenge,
                               &target_info, &message);
    if (ret) return ret;

    ret = test_difference("Challenge Messages",
                          T_NTLMv2_CBT.ChallengeMessage,
                          sizeof(T_NTLMv2_CBT.ChallengeMessage),
                          message.data, message.length);
    free(message.data);
    return ret;
}

int test_DecodeAuthenticateMessageV2CBT(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer auth_msg = { T_NTLMv2_CBT.AuthenticateMessage,
                                    sizeof(T_NTLMv2_CBT.AuthenticateMessage) };
    uint32_t type;
    struct ntlm_buffer lm_chalresp = { 0 };
    struct ntlm_buffer nt_chalresp = { 0 };
    char *dom = NULL;
    char *usr = NULL;
    char *wks = NULL;
    struct ntlm_buffer enc_sess_key = { 0 };
    uint8_t micdata[16];
    struct ntlm_buffer mic = { micdata, 16 };
    struct ntlm_key ntlmv2_key = { .length = 16 };
    struct ntlm_buffer target_info = { 0 };
    struct ntlm_buffer cb = { 0 };
    int ret, c;
    int err;

    ret = ntlm_decode_msg_type(ctx, &auth_msg, &type);
    if (ret) return ret;
    if (type != 3) return EINVAL;

    ret = ntlm_decode_auth_msg(ctx, &auth_msg, T_NTLMv2_CBT.ChallengeFlags,
                               &lm_chalresp, &nt_chalresp,
                               &dom, &usr, &wks,
                               &enc_sess_key, &target_info, &mic);
    if (ret) return ret;

    for (c = 1; lm_chalresp.length > c; c++) {
        lm_chalresp.data[0] |= lm_chalresp.data[c];
    }
    if ((lm_chalresp.length != 24) || (lm_chalresp.data[0] != 0)) {
        fprintf(stderr, "LM Challenge too short[%zd] or not all zeros!\n",
                        lm_chalresp.length);
        ret = EINVAL;
    }

    err = test_difference("Domain Names", T_NTLMv2_CBT.Domain, 0, dom, 0);
    if (err) ret = err;

    err = test_difference("User Names", T_NTLMv2_CBT.User, 0, usr, 0);
    if (err) ret = err;

    err = test_difference("Workstation Names",
                          T_NTLMv2_CBT.Workstation, 0, wks, 0);
    if (err) ret = err;

    if (enc_sess_key.length != 0) {
        fprintf(stderr, "Encrypted Random Session Key not null (%zd)!\n",
                        enc_sess_key.length);
        ret = EINVAL;
    }

    err = test_difference("MIC",
                          T_NTLMv2_CBT.MIC, sizeof(T_NTLMv2_CBT.MIC),
                          mic.data, mic.length);
    if (err) ret = err;

    ret = NTOWFv2(ctx, &T_NTLMv2_CBT.NTLMHash,
                  T_NTLMv2_CBT.User, T_NTLMv2_CBT.Domain,
                  &ntlmv2_key);
    if (ret) {
        fprintf(stderr, "NTLMv2 key generation failed!\n");
        goto done;
    }

    ret = ntlmv2_verify_nt_response(&nt_chalresp, &ntlmv2_key,
                                    T_NTLMv2_CBT.ServerChallenge);
    if (ret) {
        fprintf(stderr, "NTLMv2 Verification failed!\n");
        goto done;
    }

    ret = ntlm_decode_target_info(ctx, &target_info,
                                  NULL, NULL, NULL, NULL,
                                  NULL, NULL, NULL, NULL,
                                  NULL, &cb);
    if (ret) {
        fprintf(stderr, "NTLMv2 failed to decode target info!\n");
        goto done;
    }

    err = test_difference("CBTs",
                          T_NTLMv2_CBT.CBSum, sizeof(T_NTLMv2_CBT.CBSum),
                          cb.data, cb.length);
    if (err) ret = err;

done:
    free(lm_chalresp.data);
    free(nt_chalresp.data);
    free(dom);
    free(usr);
    free(wks);
    free(enc_sess_key.data);
    free(target_info.data);
    return ret;
}


int test_GSS_Wrap_EX(struct ntlm_ctx *ctx, struct t_gsswrapex_data *data)
{
    struct ntlm_signseal_state state;
    uint8_t outbuf[data->Ciphertext.length];
    uint8_t signbuf[16];
    struct ntlm_buffer output = { outbuf, data->Ciphertext.length };
    struct ntlm_buffer signature = { signbuf, 16 };
    int ret;
    int err;

    ret = ntlm_signseal_keys(data->flags, true,
                             &data->KeyExchangeKey, &state);
    if (ret) goto done;

    if (data->ClientSealKey.length) {
        err = test_keys("Client Sealing Keys",
                        &data->ClientSealKey, &state.send.seal_key);
        if (err) ret = err;
    }

    if (data->ClientSignKey.length) {
        err = test_keys("Client Signing Keys",
                        &data->ClientSignKey, &state.send.sign_key);
        if (err) ret = err;
    }

    if (ret) goto done;

    ret = ntlm_seal(data->flags, &state,
                    &data->Plaintext, &output, &signature);

    if (ret) {
        fprintf(stderr, "Sealing failed\n");
        goto done;
    }

    err = test_buffers("Ciphertext", &data->Ciphertext, &output);
    if (err) ret = err;

    err = test_buffers("Signature", &data->Signature, &signature);
    if (err) ret = err;

done:
    ntlm_release_rc4_state(&state);
    return ret;
}

/* An imported context whose exported key buffers were empty, or a reset
 * driven before the keys are derived, leaves the sealing key zero length.
 * RC4_set_key() then walks the key buffer with a counter that wraps only
 * at the key length, reading 256 bytes out of a 16 byte buffer, so an
 * empty key has to be refused. */
int test_ResetRC4NoKey(struct ntlm_ctx *ctx)
{
    struct ntlm_signseal_state state = { 0 };
    struct ntlm_key no_key = { .length = 0 };
    struct ntlm_key session_key = { .length = 16 };
    int ret;

    ret = ntlm_reset_rc4_state(NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
                               true, &no_key, &state);
    if (ret == 0) {
        fprintf(stderr, "empty sealing key was accepted\n");
        ntlm_release_rc4_state(&state);
        return EINVAL;
    }

    ret = ntlm_reset_rc4_state(0, false, &no_key, &state);
    if (ret == 0) {
        fprintf(stderr, "empty session key was accepted\n");
        ntlm_release_rc4_state(&state);
        return EINVAL;
    }

    /* a normally negotiated context still re-keys */
    memcpy(session_key.data, T_RandomSessionKey, 16);
    ret = ntlm_signseal_keys(NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
                             true, &session_key, &state);
    if (ret) return ret;

    ret = ntlm_reset_rc4_state(NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
                               true, &session_key, &state);
    if (ret == 0) {
        ret = ntlm_reset_rc4_state(0, false, &session_key, &state);
    }

    ntlm_release_rc4_state(&state);
    return ret;
}

#define TEST_USER_FILE ABS_SRC_DIR"/examples/test_user_file.txt"
#define TEST_DISABLED_USER_FILE ABS_SRC_DIR"/examples/test_user_file4.txt"
#define TEST_NO_LM_HASH_FILE ABS_SRC_DIR"/examples/test_user_file5.txt"

long seed = 0;
static size_t repeatable_rand(uint8_t *buf, size_t max)
{
    char *env_seed;
    size_t len;
    int i;

    if (seed == 0) {
        env_seed = getenv("NTLMSSPTEST_SEED");
        if (env_seed) {
            seed = strtol(env_seed, NULL, 0);
        } else {
            seed = time(NULL);
            fprintf(stdout, "repeatable_rand seed = %ld\n", seed);
        }
        srandom(seed);
    }

    len = random() % max;
    if (len < 5) len = 5;

    for (i = 0; i < len; i++) {
        buf[i] = random();
    }

    return len;
}

#define CASE(X) case X: return #X

const char *gss_maj_to_str(uint32_t err)
{
    switch (err) {
    CASE(GSS_S_COMPLETE);
    /* caling errors */
    CASE(GSS_S_CALL_INACCESSIBLE_READ);
    CASE(GSS_S_CALL_INACCESSIBLE_WRITE);
    CASE(GSS_S_CALL_BAD_STRUCTURE);
    /* routine errors */
    CASE(GSS_S_BAD_MECH);
    CASE(GSS_S_BAD_NAME);
    CASE(GSS_S_BAD_NAMETYPE);
    CASE(GSS_S_BAD_BINDINGS);
    CASE(GSS_S_BAD_STATUS);
    CASE(GSS_S_BAD_SIG);
    CASE(GSS_S_NO_CRED);
    CASE(GSS_S_NO_CONTEXT);
    CASE(GSS_S_DEFECTIVE_TOKEN);
    CASE(GSS_S_CREDENTIALS_EXPIRED);
    CASE(GSS_S_CONTEXT_EXPIRED);
    CASE(GSS_S_BAD_QOP);
    CASE(GSS_S_UNAUTHORIZED);
    CASE(GSS_S_UNAVAILABLE);
    CASE(GSS_S_DUPLICATE_ELEMENT);
    CASE(GSS_S_NAME_NOT_MN);
    CASE(GSS_S_BAD_MECH_ATTR);
    /* supplementary info */
    CASE(GSS_S_CONTINUE_NEEDED);
    CASE(GSS_S_DUPLICATE_TOKEN);
    CASE(GSS_S_OLD_TOKEN);
    CASE(GSS_S_UNSEQ_TOKEN);
    CASE(GSS_S_GAP_TOKEN);
    default:
        return "Unknown Error";
    }
}

static void print_min_status(uint32_t err)
{
    gss_buffer_desc buf;
    uint32_t msgctx = 0;
    uint32_t retmaj;
    uint32_t retmin;

    do {
        retmaj = gssntlm_display_status(&retmin, err, GSS_C_MECH_CODE,
                                        NULL, &msgctx, &buf);
        if (retmaj) {
            fprintf(stderr, "!!gssntlm_display_status failed for err=%d", err);
            msgctx = 0;
        } else {
            fprintf(stderr, "%.*s%.*s",
                            (int)buf.length, (char *)buf.value,
                            msgctx, " ");
            (void)gss_release_buffer(&retmin, &buf);
        }
    } while (msgctx);
}

int test_Errors(void)
{
    int i;
    for (i = ERR_BASE; i < ERR_LAST; i++) {
        fprintf(stderr, "%x: ", i);
        print_min_status(i);
        fprintf(stderr, "\n");
    }
    return 0;
}

static void print_gss_error(const char *text, uint32_t maj, uint32_t min)
{

    fprintf(stderr, "%s Major Error: [%s] Minor Error: [",
                    text, gss_maj_to_str(maj));
    print_min_status(min);
    fprintf(stderr, "]\n");
    fflush(stderr);
}

int test_gssapi_1(bool user_env_file, bool use_cb, bool no_seal, bool use_cs)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    uint32_t retmin, retmaj;
    const char *msg = "Sample, payload checking, message.";
    gss_buffer_desc message = { strlen(msg), discard_const(msg) };
    gss_buffer_desc ctx_token;
    gss_OID actual_mech = GSS_C_NO_OID;
    uint8_t rand_cb[128];
    struct gss_channel_bindings_struct cbts = { 0 };
    gss_channel_bindings_t cbt = GSS_C_NO_CHANNEL_BINDINGS;
    gss_buffer_set_t data_set = NULL;
    gss_OID_desc sasl_ssf_oid = {
        11, discard_const("\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x05\x0f")
    };
    gss_key_value_element_desc cs_el;
    gss_key_value_set_desc cs;
    gss_const_key_value_set_t cred_store = GSS_C_NO_CRED_STORE;
    uint32_t ssf, expect_ssf;
    uint32_t req_flags;
    uint32_t unsupported_flags = GSS_C_DELEG_FLAG | GSS_C_DELEG_POLICY_FLAG |
                                 GSS_C_MUTUAL_FLAG | GSS_C_PROT_READY_FLAG;
    uint32_t ret_flags = 0;
    int conf_state;
    int ret;

    if (use_cs) {
        /* always use the default test file and name in this mode for now */
        cs_el.key = GSS_NTLMSSP_CS_KEYFILE;
        cs_el.value = TEST_USER_FILE;
        cs.count = 1;
        cs.elements = &cs_el;
        cred_store = &cs;
        username = NULL;
    } else {
        setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
        username = getenv("TEST_USER_NAME");
    }

    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }
    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    if (user_env_file || use_cs) {
        retmaj = gssntlm_acquire_cred_from(&retmin, NULL,
                                           (gss_name_t)gss_username,
                                           GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                           GSS_C_INITIATE, cred_store,
                                           &cli_cred, NULL, NULL);
        if (retmaj != GSS_S_COMPLETE) {
            print_gss_error("gssntlm_acquire_cred(username) failed!",
                            retmaj, retmin);
            ret = EINVAL;
            goto done;
        }
    } else {
        pwbuf.value = discard_const(password);
        pwbuf.length = strlen(password);
        retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                    (gss_name_t)gss_username,
                                                    (gss_buffer_t)&pwbuf,
                                                    GSS_C_INDEFINITE,
                                                    GSS_C_NO_OID_SET,
                                                    GSS_C_INITIATE,
                                                    &cli_cred, NULL, NULL);
        if (retmaj != GSS_S_COMPLETE) {
            print_gss_error("gssntlm_acquire_cred_with_password failed!",
                            retmaj, retmin);
            ret = EINVAL;
            goto done;
        }
    }

    retmaj = gssntlm_inquire_cred_by_mech(&retmin, cli_cred, GSS_C_NO_OID,
                                          NULL, NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_cred_by_mech failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    retmaj = gssntlm_acquire_cred_from(&retmin, NULL,
                                       (gss_name_t)gss_srvname,
                                       GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                       GSS_C_ACCEPT, cred_store,
                                       &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (use_cb) {
        /* generate random cb */
        cbts.application_data.length = repeatable_rand(rand_cb, 128);
        cbts.application_data.value = rand_cb;
        cbt = &cbts;
    }

    if (no_seal) {
        req_flags = GSS_C_INTEG_FLAG;
    } else {
        req_flags = GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG;
    }
    /* ask for services NTLM does not implement too, they must not be
     * reported back as available */
    req_flags |= unsupported_flags;

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      req_flags, 0, cbt,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      &ret_flags, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (ret_flags & unsupported_flags) {
        fprintf(stderr, "init_sec_context 1 returned unsupported "
                        "services: 0x%08x\n", ret_flags & unsupported_flags);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, cbt,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    /* test importing and exporting context before it is fully estabished */
    retmaj = gssntlm_export_sec_context(&retmin, &srv_ctx, &ctx_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_export_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    retmaj = gssntlm_import_sec_context(&retmin, &ctx_token, &srv_ctx);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    gss_release_buffer(&retmin, &ctx_token);

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      req_flags, 0, cbt,
                                      &srv_token, &actual_mech, &cli_token,
                                      &ret_flags, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_init_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (ret_flags & unsupported_flags) {
        fprintf(stderr, "init_sec_context 2 returned unsupported "
                        "services: 0x%08x\n", ret_flags & unsupported_flags);
        ret = EINVAL;
        goto done;
    }
    if (!(ret_flags & GSS_C_INTEG_FLAG)) {
        fprintf(stderr, "init_sec_context 2 did not report integrity!\n");
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_inquire_context(&retmin, cli_ctx, NULL, NULL, NULL,
                                     NULL, &ret_flags, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_inquire_context failed!", retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    if (ret_flags & unsupported_flags) {
        fprintf(stderr, "inquire_context reported unsupported "
                        "services: 0x%08x\n", ret_flags & unsupported_flags);
        ret = EINVAL;
        goto done;
    }

    if (!actual_mech) {
        fprintf(stderr, "Expected actual mech to be returned!\n");
        ret = EINVAL;
        goto done;
    }
    actual_mech = GSS_C_NO_OID;

    gss_release_buffer(&retmin, &srv_token);

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, cbt,
                                        NULL, &actual_mech, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_accept_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (!actual_mech) {
        fprintf(stderr, "Expected actual mech to be returned!\n");
        ret = EINVAL;
        goto done;
    }
    actual_mech = GSS_C_NO_OID;

    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);

    /* test importing and exporting context after it is fully estabished */
    retmaj = gssntlm_export_sec_context(&retmin, &cli_ctx, &ctx_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_export_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    retmaj = gssntlm_import_sec_context(&retmin, &ctx_token, &cli_ctx);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    gss_release_buffer(&retmin, &ctx_token);

    retmaj = gssntlm_get_mic(&retmin, cli_ctx, 0, &message, &cli_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_get_mic(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_verify_mic(&retmin, srv_ctx, &message, &cli_token, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_verify_mic(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    retmaj = gssntlm_get_mic(&retmin, srv_ctx, 0, &message, &srv_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_get_mic(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_verify_mic(&retmin, cli_ctx, &message, &srv_token, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_verify_mic(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &srv_token);

    retmaj = gssntlm_wrap(&retmin, cli_ctx, 1, 0, &message, &conf_state,
                          &cli_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_wrap(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    if (conf_state == 0) {
        fprintf(stderr, "WARN: gssntlm_wrap(cli) gave 0 conf_state!\n");
        fflush(stderr);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_unwrap(&retmin, srv_ctx,
                            &cli_token, &srv_token, &conf_state, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_unwrap(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    if (!no_seal && conf_state == 0) {
        fprintf(stderr, "WARN: gssntlm_wrap(srv) gave 0 conf_state!\n");
        fflush(stderr);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);

    retmaj = gssntlm_wrap(&retmin, srv_ctx, 1, 0, &message, &conf_state,
                          &srv_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_wrap(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    if (conf_state == 0) {
        fprintf(stderr, "WARN: gssntlm_wrap(srv) gave 0 conf_state!\n");
        fflush(stderr);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_unwrap(&retmin, cli_ctx,
                            &srv_token, &cli_token, &conf_state, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_unwrap(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    if (!no_seal && conf_state == 0) {
        fprintf(stderr, "WARN: gssntlm_wrap(cli) gave 0 conf_state!\n");
        fflush(stderr);
        ret = EINVAL;
        goto done;
    }

    if (memcmp(message.value, cli_token.value, cli_token.length) != 0) {
        print_gss_error("sealing and unsealing failed to return the "
                        "same result",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* A peer supplied MIC or wrap token shorter than the 16 byte NTLM
     * signature must be refused as defective, not read past its end. */
    {
        uint8_t shortbuf[4] = { 0 };
        gss_buffer_desc shorttok = { sizeof(shortbuf), shortbuf };
        gss_buffer_desc shortout = { 0, NULL };

        retmaj = gssntlm_verify_mic(&retmin, srv_ctx, &message,
                                    &shorttok, NULL);
        if (retmaj != GSS_S_DEFECTIVE_TOKEN) {
            print_gss_error("gssntlm_verify_mic accepted a short token!",
                            retmaj, retmin);
            ret = EINVAL;
            goto done;
        }

        retmaj = gssntlm_unwrap(&retmin, srv_ctx, &shorttok, &shortout,
                                NULL, NULL);
        if (retmaj != GSS_S_DEFECTIVE_TOKEN) {
            print_gss_error("gssntlm_unwrap accepted a short token!",
                            retmaj, retmin);
            ret = EINVAL;
            goto done;
        }
    }

    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);

    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);

    retmaj = gssntlm_inquire_context(&retmin, srv_ctx,
                                     &gss_username, &gss_srvname,
                                     NULL, NULL, NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_inquire_context failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_display_name(&retmin, gss_username, &nbuf, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_display_name failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (strcmp(nbuf.value, username) != 0) {
        fprintf(stderr, "Expected username of [%s] but got [%s] instead!\n",
                        username, (char *)nbuf.value);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &nbuf);

    /* an established context must report the time it has left, and an
     * expired one none at all */
    {
        struct gssntlm_ctx *sctx = (struct gssntlm_ctx *)srv_ctx;
        time_t expiration = sctx->expiration_time;
        uint32_t lifetime = 0;

        retmaj = gssntlm_inquire_context(&retmin, srv_ctx, NULL, NULL,
                                         &lifetime, NULL, NULL, NULL, NULL);
        if (retmaj != GSS_S_COMPLETE || lifetime == 0 ||
            lifetime > MAX_CHALRESP_LIFETIME) {
            fprintf(stderr, "Wrong lifetime %u for established context\n",
                    (unsigned int)lifetime);
            ret = EINVAL;
            goto done;
        }

        sctx->expiration_time = time(NULL) - 60;
        retmaj = gssntlm_inquire_context(&retmin, srv_ctx, NULL, NULL,
                                         &lifetime, NULL, NULL, NULL, NULL);
        sctx->expiration_time = expiration;
        if (retmaj != GSS_S_COMPLETE || lifetime != 0) {
            fprintf(stderr, "Wrong lifetime %u for expired context\n",
                    (unsigned int)lifetime);
            ret = EINVAL;
            goto done;
        }
    }

    retmaj = gssntlm_inquire_sec_context_by_oid(&retmin, srv_ctx,
                                                &sasl_ssf_oid, &data_set);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_inquire_sec_context_by_oid failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    if (data_set == NULL || data_set->count != 1) {
        fprintf(stderr, "Expected 1 data_set element\n");
        return EINVAL;
    }
    ssf = be32toh(*(uint32_t *)data_set->elements[0].value);
    expect_ssf = 64;
    if (no_seal) {
        expect_ssf = 1;
    }
    if (ssf != expect_ssf) {
        fprintf(stderr, "Expected SSF of %u, got: %u\n",
                (unsigned int)expect_ssf, (unsigned int)ssf);
        return EINVAL;
    }

    ret = 0;

done:
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    gss_release_buffer_set(&retmin, &data_set);
    return ret;
}

int inner_setup_channel(gss_cred_id_t cli_cred, gss_ctx_id_t *cli_ctx,
                        gss_cred_id_t srv_cred, gss_ctx_id_t *srv_ctx,
                        gss_name_t gss_srvname, int *step)
{
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    uint32_t retmin, retmaj;
    uint32_t req_flags = 0;
    int ret;

    *step = 1;
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      req_flags, 0, GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    *step = 2;
    retmaj = gssntlm_accept_sec_context(&retmin, srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    *step = 3;
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      req_flags, 0, GSS_C_NO_CHANNEL_BINDINGS,
                                      &srv_token, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_init_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &srv_token);

    *step = 4;
    retmaj = gssntlm_accept_sec_context(&retmin, srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_accept_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    return ret;
}

int test_gssapi_neg_flags(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_OID_desc gssntlm_neg_flags_oid = {
        GSS_NTLMSSP_NEG_FLAGS_OID_LENGTH,
        discard_const(GSS_NTLMSSP_NEG_FLAGS_OID_STRING)
    };
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    gss_buffer_desc value;
    uint32_t neg_flags;
    uint32_t retmin, retmaj;
    int step;
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    username = getenv("TEST_USER_NAME");

    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }
    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                (gss_name_t)gss_username,
                                                (gss_buffer_t)&pwbuf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    ret = inner_setup_channel(cli_cred, &cli_ctx, srv_cred, &srv_ctx,
                              gss_srvname, &step);
    if (ret != 0) {
        goto done;
    }

    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);

    /* test again with different neg flags */
    neg_flags = NTLMSSP_NEGOTIATE_128 \
                | NTLMSSP_NEGOTIATE_NTLM \
                | NTLMSSP_NEGOTIATE_UNICODE;
    value.value = &neg_flags;
    value.length = sizeof(neg_flags);

    retmaj = gssntlm_set_cred_option(&retmin, &cli_cred,
                                     &gssntlm_neg_flags_oid, &value);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_set_cred_option(cli_cred) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    ret = inner_setup_channel(cli_cred, &cli_ctx, srv_cred, &srv_ctx,
                              gss_srvname, &step);
    if (ret != 0) {
        goto done;
    }
    fprintf(stderr, "1 ");

    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);

    /* test again with incompatible neg flags */
    neg_flags = NTLMSSP_NEGOTIATE_56;
    value.value = &neg_flags;
    value.length = sizeof(neg_flags);

    retmaj = gssntlm_set_cred_option(&retmin, &srv_cred,
                                     &gssntlm_neg_flags_oid, &value);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_set_cred_option(srv_cred) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    ret = inner_setup_channel(cli_cred, &cli_ctx, srv_cred, &srv_ctx,
                              gss_srvname, &step);
    if (!(ret == 22 && step == 2)) {
        fprintf(stderr, "Expected Negotiataion failure (%d, %d)\n", ret, step);
        ret = EINVAL;
        goto done;
    }
    fprintf(stderr, "2 ");

    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);

    /* test again with reset flags */
    value.value = NULL;
    value.length = 0;
    retmaj = gssntlm_set_cred_option(&retmin, &cli_cred,
                                     &gssntlm_neg_flags_oid, &value);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_set_cred_option(cli_cred) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_set_cred_option(&retmin, &srv_cred,
                                     &gssntlm_neg_flags_oid, &value);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_set_cred_option(srv_cred) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    ret = inner_setup_channel(cli_cred, &cli_ctx, srv_cred, &srv_ctx,
                              gss_srvname, &step);
    if (ret != 0) {
        goto done;
    }
    fprintf(stderr, "3 ");

    ret = 0;

done:
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return ret;
}

int test_dummy_signature(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    const char *msgstr = "a message from the peer";
    uint8_t dummy[NTLM_SIGNATURE_SIZE] = { 0x01, 0x00, 0x00, 0x00 };
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc message = { 0 };
    gss_buffer_desc token = { 0 };
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    uint32_t retmin, retmaj;
    int step;
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    username = getenv("TEST_USER_NAME");

    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }
    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                (gss_name_t)gss_username,
                                                (gss_buffer_t)&pwbuf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* inner_setup_channel() requests no GSS services, so the contexts
     * agree on NTLMSSP_NEGOTIATE_ALWAYS_SIGN without
     * NTLMSSP_NEGOTIATE_SIGN and no signing keys are derived */
    ret = inner_setup_channel(cli_cred, &cli_ctx, srv_cred, &srv_ctx,
                              gss_srvname, &step);
    if (ret != 0) {
        fprintf(stderr, "inner_setup_channel failed at step %d\n", step);
        goto done;
    }

    message.value = discard_const(msgstr);
    message.length = strlen(msgstr);

    retmaj = gssntlm_get_mic(&retmin, cli_ctx, 0, &message, &token);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "gssntlm_get_mic() handed out a MIC for a context "
                        "that negotiated no signing\n");
        gss_release_buffer(&retmin, &token);
        ret = EINVAL;
        goto done;
    }

    /* the dummy signature matches any message, so it must not verify */
    token.value = dummy;
    token.length = sizeof(dummy);
    retmaj = gssntlm_verify_mic(&retmin, srv_ctx, &message, &token, NULL);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "gssntlm_verify_mic() accepted the dummy "
                        "signature\n");
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return ret;
}

int test_gssapi_domsrv_local_v1(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    char *old_lvl = NULL;
    uint32_t retmin, retmaj;
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    username = getenv("TEST_USER_NAME");

    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }

    if (getenv("LM_COMPAT_LEVEL")) {
        old_lvl = strdup(getenv("LM_COMPAT_LEVEL"));
    }

    /* the client is allowed to send NTLMv1 responses */
    setenv("LM_COMPAT_LEVEL", "0", 1);

    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                (gss_name_t)gss_username,
                                                (gss_buffer_t)&pwbuf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      0, 0, GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* the server is a domain member that only accepts NTLMv2, but the
     * user is verified locally from the user file, not by a DC */
    setenv("LM_COMPAT_LEVEL", "5", 1);
    setenv("NETBIOS_DOMAIN_NAME", "TESTDOM", 1);
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    unsetenv("NETBIOS_DOMAIN_NAME");
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      0, 0, GSS_C_NO_CHANNEL_BINDINGS,
                                      &srv_token, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_init_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &srv_token);

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "NTLMv1 response accepted with LM_COMPAT_LEVEL 5\n");
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    if (old_lvl) {
        setenv("LM_COMPAT_LEVEL", old_lvl, 1);
        free(old_lvl);
    } else {
        unsetenv("LM_COMPAT_LEVEL");
    }
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return ret;
}

/* Runs a whole exchange with the server at LM_COMPAT_LEVEL 2 and returns the
 * status of the last accept call, or GSS_S_CONTINUE_NEEDED if it was not
 * reached */
static uint32_t domsrv_lm_key_exchange(const char *cli_lvl, uint32_t req,
                                       bool tamper)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc neg = { 0 };
    gss_buffer_desc chal = { 0 };
    gss_buffer_desc auth = { 0 };
    gss_buffer_desc out = { 0 };
    gss_name_t user = GSS_C_NO_NAME;
    gss_name_t srv = GSS_C_NO_NAME;
    gss_buffer_desc buf;
    uint32_t retmaj, retmin;
    uint32_t result = GSS_S_CONTINUE_NEEDED;

    setenv("LM_COMPAT_LEVEL", cli_lvl, 1);

    buf.value = discard_const("TESTDOM\\testuser");
    buf.length = strlen(buf.value);
    retmaj = gssntlm_import_name(&retmin, &buf, GSS_C_NT_USER_NAME, &user);
    if (retmaj != GSS_S_COMPLETE) goto done;

    buf.value = discard_const("test@testserver");
    buf.length = strlen(buf.value);
    retmaj = gssntlm_import_name(&retmin, &buf, GSS_C_NT_HOSTBASED_SERVICE,
                                 &srv);
    if (retmaj != GSS_S_COMPLETE) goto done;

    buf.value = discard_const("testpassword");
    buf.length = strlen(buf.value);
    retmaj = gssntlm_acquire_cred_with_password(&retmin, user, &buf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    retmaj = gssntlm_acquire_cred(&retmin, srv, GSS_C_INDEFINITE,
                                  GSS_C_NO_OID_SET, GSS_C_ACCEPT,
                                  &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx, srv,
                                      GSS_C_NO_OID, req, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &neg,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;

    if (tamper) {
        struct wire_neg_msg *msg = (struct wire_neg_msg *)neg.value;
        uint32_t flags = le32toh(msg->neg_flags);

        flags &= ~NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY;
        flags |= NTLMSSP_REQUEST_NON_NT_SESSION_KEY;
        msg->neg_flags = htole32(flags);
    }

    setenv("LM_COMPAT_LEVEL", "2", 1);
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred, &neg,
                                        GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                        &chal, NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;

    setenv("LM_COMPAT_LEVEL", cli_lvl, 1);
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx, srv,
                                      GSS_C_NO_OID, req, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS, &chal, NULL,
                                      &auth, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    setenv("LM_COMPAT_LEVEL", "2", 1);
    result = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred, &auth,
                                        GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                        &out, NULL, NULL, NULL);

done:
    gss_release_buffer(&retmin, &neg);
    gss_release_buffer(&retmin, &chal);
    gss_release_buffer(&retmin, &auth);
    gss_release_buffer(&retmin, &out);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &user);
    gssntlm_release_name(&retmin, &srv);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return result;
}

/* A domain member offers the LM key flags on behalf of the DC. When the user
 * is verified locally and the policy forbids LM there is no LM hash, so the
 * key exchange key must not be derived from it */
int test_gssapi_domsrv_local_lm_key(void)
{
    char *old_lvl = NULL;
    uint32_t retmaj;
    uint32_t req = GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG;
    int ret = 0;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    if (getenv("LM_COMPAT_LEVEL")) {
        old_lvl = strdup(getenv("LM_COMPAT_LEVEL"));
    }
    setenv("NETBIOS_DOMAIN_NAME", "TESTDOM", 1);

    retmaj = domsrv_lm_key_exchange("2", req, false);
    if (retmaj != GSS_S_COMPLETE) {
        fprintf(stderr, "Unmodified exchange failed: %x\n", retmaj);
        ret = EINVAL;
    }

    /* a client that does not ask for the LM key can still authenticate */
    retmaj = domsrv_lm_key_exchange("0", 0, false);
    if (retmaj != GSS_S_COMPLETE) {
        fprintf(stderr, "Authentication only exchange failed: %x\n", retmaj);
        ret = EINVAL;
    }

    /* the key must be refused even without sign and seal */
    retmaj = domsrv_lm_key_exchange("2", 0, true);
    if (retmaj == GSS_S_COMPLETE || retmaj == GSS_S_CONTINUE_NEEDED) {
        fprintf(stderr, "Missing LM key not refused without sign or seal: "
                        "%x\n", retmaj);
        ret = EINVAL;
    }

    retmaj = domsrv_lm_key_exchange("2", req, true);
    if (retmaj == GSS_S_COMPLETE || retmaj == GSS_S_CONTINUE_NEEDED) {
        fprintf(stderr, "Missing LM key not refused: %x\n", retmaj);
        ret = EINVAL;
    }

    unsetenv("NETBIOS_DOMAIN_NAME");
    if (old_lvl) {
        setenv("LM_COMPAT_LEVEL", old_lvl, 1);
        free(old_lvl);
    } else {
        unsetenv("LM_COMPAT_LEVEL");
    }
    return ret;
}

int test_gssapi_cb_no_ntlmv2(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    uint8_t rand_cb[128];
    struct gss_channel_bindings_struct cbts = { 0 };
    char *old_lvl = NULL;
    uint32_t retmin, retmaj;
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    username = getenv("TEST_USER_NAME");

    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }

    if (getenv("LM_COMPAT_LEVEL")) {
        old_lvl = strdup(getenv("LM_COMPAT_LEVEL"));
    }

    /* the client is restricted to NTLMv1, which carries no AV_PAIR list
     * and therefore cannot convey the channel bindings below */
    setenv("LM_COMPAT_LEVEL", "0", 1);

    cbts.application_data.length = repeatable_rand(rand_cb, 128);
    cbts.application_data.value = rand_cb;

    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                (gss_name_t)gss_username,
                                                (gss_buffer_t)&pwbuf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      0, 0, &cbts,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    /* the authenticate message cannot hold the bindings, so the context
     * must not be established as if it had been bound */
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      0, 0, &cbts,
                                      &srv_token, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_BAD_BINDINGS) {
        fprintf(stderr, "NTLMv1 context established with channel bindings "
                        "the authenticate message does not carry\n");
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    if (old_lvl) {
        setenv("LM_COMPAT_LEVEL", old_lvl, 1);
        free(old_lvl);
    } else {
        unsetenv("LM_COMPAT_LEVEL");
    }
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return ret;
}

int test_gssapi_lmv2_tampered_blob(struct ntlm_ctx *ctx)
{
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc nbuf;
    struct gss_channel_bindings_struct cbts = { 0 };
    char cli_cb_data[] = "client channel";
    char srv_cb_data[] = "server channel";
    struct ntlm_buffer cli_cb = { (uint8_t *)cli_cb_data,
                                  sizeof(cli_cb_data) };
    struct ntlm_buffer no_cb = { NULL, 0 };
    uint8_t chalbuf[8];
    struct ntlm_buffer challenge = { chalbuf, 8 };
    uint8_t client_chal[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    struct ntlm_buffer message = { 0 };
    struct ntlm_buffer chal_ti = { 0 };
    struct ntlm_buffer signed_ti = { 0 };
    struct ntlm_buffer tampered_ti = { 0 };
    struct ntlm_buffer nt_resp = { 0 };
    struct ntlm_buffer tampered_nt = { 0 };
    struct ntlm_buffer lm_resp = { 0 };
    struct ntlm_buffer auth_msg = { 0 };
    struct ntlm_key nt_hash = { .length = 16 };
    struct ntlm_key ntlmv2_key = { .length = 16 };
    struct gssntlm_ctx *gctx;
    char *trg = NULL;
    char *old_lvl = NULL;
    uint64_t srv_time = 0;
    uint32_t flags;
    uint32_t retmin, retmaj;
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);

    if (getenv("LM_COMPAT_LEVEL")) {
        old_lvl = strdup(getenv("LM_COMPAT_LEVEL"));
    }

    /* an acceptor that still allows LM style responses */
    setenv("LM_COMPAT_LEVEL", "1", 1);

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    flags = NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_REQUEST_TARGET |
            NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
            NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
            NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_128 |
            NTLMSSP_NEGOTIATE_56;
    ret = ntlm_encode_neg_msg(ctx, flags, NULL, NULL, &message);
    if (ret) goto done;

    cli_token.value = message.data;
    cli_token.length = message.length;
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    message.data = srv_token.value;
    message.length = srv_token.length;
    ret = ntlm_decode_chal_msg(ctx, &message, &flags, &trg,
                               &challenge, &chal_ti);
    if (ret) goto done;

    /* the client binds its NTLMv2 blob to its own channel ... */
    ret = ntlm_process_target_info(ctx, false, &chal_ti, NULL, &cli_cb,
                                   &signed_ti, &srv_time, NULL);
    if (ret) goto done;
    /* ... and a relaying attacker strips the binding from the blob */
    ret = ntlm_process_target_info(ctx, false, &chal_ti, NULL, &no_cb,
                                   &tampered_ti, &srv_time, NULL);
    if (ret) goto done;

    ret = NTOWFv1(password, &nt_hash);
    if (ret) goto done;
    ret = NTOWFv2(ctx, &nt_hash, "testuser", "TESTDOM", &ntlmv2_key);
    if (ret) goto done;

    ret = ntlmv2_compute_nt_response(&ntlmv2_key, chalbuf, client_chal,
                                     srv_time, &signed_ti, &nt_resp);
    if (ret) goto done;
    ret = ntlmv2_compute_nt_response(&ntlmv2_key, chalbuf, client_chal,
                                     srv_time, &tampered_ti, &tampered_nt);
    if (ret) goto done;
    /* keep the client's NT proof, which no longer matches the blob */
    memcpy(tampered_nt.data, nt_resp.data, 16);

    /* the client also sent a (valid) LMv2 response */
    ret = ntlmv2_compute_lm_response(&ntlmv2_key, chalbuf, client_chal,
                                     &lm_resp);
    if (ret) goto done;

    gctx = (struct gssntlm_ctx *)srv_ctx;
    ret = ntlm_encode_auth_msg(ctx, gctx->neg_flags, &lm_resp, &tampered_nt,
                               discard_const("TESTDOM"),
                               discard_const("testuser"),
                               NULL, NULL, NULL, &auth_msg);
    if (ret) goto done;

    cbts.application_data.value = srv_cb_data;
    cbts.application_data.length = sizeof(srv_cb_data);

    gss_release_buffer(&retmin, &srv_token);
    cli_token.value = auth_msg.data;
    cli_token.length = auth_msg.length;
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, &cbts,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "Tampered NTLMv2 blob accepted via LMv2\n");
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    if (old_lvl) {
        setenv("LM_COMPAT_LEVEL", old_lvl, 1);
        free(old_lvl);
    } else {
        unsetenv("LM_COMPAT_LEVEL");
    }
    gss_release_buffer(&retmin, &srv_token);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &srv_cred);
    free(trg);
    free(chal_ti.data);
    free(signed_ti.data);
    free(tampered_ti.data);
    free(nt_resp.data);
    free(tampered_nt.data);
    free(lm_resp.data);
    free(auth_msg.data);
    return ret;
}

int test_gssapi_srv_cb_required(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc cli_token = GSS_C_EMPTY_BUFFER;
    gss_buffer_desc srv_token = GSS_C_EMPTY_BUFFER;
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc nbuf;
    struct gss_channel_bindings_struct cbts = { 0 };
    char srv_cb_data[] = "tls-server-end-point:server-cert";
    uint32_t retmin, retmaj;
    int ret = EINVAL;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 1);

    nbuf.value = discard_const("TESTDOM\\testuser");
    nbuf.length = strlen(nbuf.value);
    retmaj = gssntlm_import_name(&retmin, &nbuf, GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) goto done;
    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE, &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) goto done;
    retmaj = gssntlm_acquire_cred(&retmin, gss_username, GSS_C_INDEFINITE,
                                  GSS_C_NO_OID_SET, GSS_C_INITIATE,
                                  &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;
    retmaj = gssntlm_acquire_cred(&retmin, gss_srvname, GSS_C_INDEFINITE,
                                  GSS_C_NO_OID_SET, GSS_C_ACCEPT,
                                  &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    cbts.application_data.value = srv_cb_data;
    cbts.application_data.length = strlen(srv_cb_data);

    /* the initiator sends no channel bindings ... */
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      GSS_C_INTEG_FLAG, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;
    /* ... but the acceptor requires them */
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, &cbts, NULL, NULL,
                                        &srv_token, NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;
    gss_release_buffer(&retmin, &cli_token);
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      GSS_C_INTEG_FLAG, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS,
                                      &srv_token, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;
    gss_release_buffer(&retmin, &srv_token);
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, &cbts, NULL, NULL,
                                        &srv_token, NULL, NULL, NULL);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "Missing channel bindings accepted by acceptor\n");
        goto done;
    }
    ret = 0;
done:
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    if (cli_ctx != GSS_C_NO_CONTEXT)
        gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    if (srv_ctx != GSS_C_NO_CONTEXT)
        gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    if (cli_cred != GSS_C_NO_CREDENTIAL)
        gssntlm_release_cred(&retmin, &cli_cred);
    if (srv_cred != GSS_C_NO_CREDENTIAL)
        gssntlm_release_cred(&retmin, &srv_cred);
    if (gss_username) gssntlm_release_name(&retmin, &gss_username);
    if (gss_srvname) gssntlm_release_name(&retmin, &gss_srvname);
    return ret;
}

/* Same packed layout gss_serialize.c writes into an exported context. */
#pragma pack(push, 1)
struct test_relmem {
    uint32_t ptr;
    uint32_t len;
};
struct test_export_attrs {
    uint16_t count;
    struct test_relmem buffers;
};
struct test_export_name {
    uint8_t type;
    struct test_relmem dom_or_spn;
    struct test_relmem name;
    struct test_export_attrs attrs;
};
struct test_export_keys {
    struct test_relmem sign_key;
    struct test_relmem seal_key;
    struct test_relmem rc4_state;
    uint32_t seq_num;
};
struct test_export_ctx {
    uint16_t version;
    uint8_t role;
    uint8_t stage;
    uint8_t sec_req;
    struct test_relmem workstation;
    struct test_relmem nego_msg;
    struct test_relmem chal_msg;
    struct test_relmem auth_msg;
    struct test_export_name source;
    struct test_export_name target;
    uint8_t server_chal[8];
    uint32_t gss_flags;
    uint32_t neg_flags;
    struct test_relmem exported_session_key;
    struct test_export_keys send;
    struct test_export_keys recv;
    uint8_t int_flags;
    uint64_t expration_time;
    uint8_t data[];
};
#pragma pack(pop)

int test_gssapi_import_missing_seal_state(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t imported = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    gss_buffer_desc ctx_token = { 0 };
    gss_buffer_desc message = { 0 };
    gss_buffer_desc mic = { 0 };
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    struct test_export_ctx *ectx;
    uint32_t retmin, retmaj;
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    username = getenv("TEST_USER_NAME");
    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }

    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                (gss_name_t)gss_username,
                                                (gss_buffer_t)&pwbuf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      GSS_C_INTEG_FLAG | GSS_C_CONF_FLAG,
                                      0, GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      GSS_C_INTEG_FLAG | GSS_C_CONF_FLAG,
                                      0, GSS_C_NO_CHANNEL_BINDINGS,
                                      &srv_token, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_init_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &srv_token);
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_accept_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_export_sec_context(&retmin, &srv_ctx, &ctx_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_export_sec_context failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* a complete token must still import and sign */
    retmaj = gssntlm_import_sec_context(&retmin, &ctx_token, &imported);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_sec_context of a good token failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    message.value = discard_const("exported context");
    message.length = strlen(message.value);
    retmaj = gssntlm_get_mic(&retmin, imported, GSS_C_QOP_DEFAULT, &message,
                             &mic);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_get_mic on imported context failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    gss_release_buffer(&retmin, &mic);
    gssntlm_delete_sec_context(&retmin, &imported, GSS_C_NO_BUFFER);
    imported = GSS_C_NO_CONTEXT;

    if (ctx_token.length < sizeof(struct test_export_ctx)) {
        fprintf(stderr, "exported context token is too short\n");
        ret = EINVAL;
        goto done;
    }
    ectx = (struct test_export_ctx *)ctx_token.value;
    if ((ectx->send.rc4_state.len == 0) ||
        (ectx->recv.rc4_state.len == 0)) {
        fprintf(stderr, "exported context is missing RC4 state\n");
        ret = EINVAL;
        goto done;
    }

    /* drop the RC4 state the way a truncated or edited token would */
    ectx->send.rc4_state.len = 0;
    ectx->recv.rc4_state.len = 0;

    retmaj = gssntlm_import_sec_context(&retmin, &ctx_token, &imported);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "imported a context that has no RC4 seal state\n");
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    gss_release_buffer(&retmin, &ctx_token);
    gss_release_buffer(&retmin, &mic);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &imported, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return ret;
}

int test_gssapi_conf_only_mic(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    gss_buffer_desc message = { 0 };
    gss_buffer_desc forged_mic = { 0 };
    /* the NTLMSSP dummy signature: version 1 followed by zeros */
    uint8_t dummy_sig[16] = { 0x01, 0x00, 0x00, 0x00 };
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    uint32_t ret_flags = 0;
    uint32_t retmin, retmaj;
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    username = getenv("TEST_USER_NAME");

    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }

    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                (gss_name_t)gss_username,
                                                (gss_buffer_t)&pwbuf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* request confidentiality only */
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      GSS_C_CONF_FLAG, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      GSS_C_CONF_FLAG, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS,
                                      &srv_token, NULL, &cli_token,
                                      &ret_flags, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_init_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &srv_token);

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_accept_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (!(ret_flags & GSS_C_INTEG_FLAG)) {
        /* no integrity claimed, nothing more to check */
        ret = 0;
        goto done;
    }

    message.value = discard_const("test message");
    message.length = strlen(message.value);

    /* a real signature from the server must verify */
    gss_release_buffer(&retmin, &srv_token);
    retmaj = gssntlm_get_mic(&retmin, srv_ctx, 0, &message, &srv_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_get_mic failed!", retmaj, retmin);
        ret = EINVAL;
        goto done;
    }
    retmaj = gssntlm_verify_mic(&retmin, cli_ctx, &message, &srv_token,
                                NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_verify_mic failed!", retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* integrity is claimed, so a message carrying the dummy signature
     * must not verify */
    message.value = discard_const("forged message");
    message.length = strlen(message.value);
    forged_mic.value = dummy_sig;
    forged_mic.length = sizeof(dummy_sig);
    retmaj = gssntlm_verify_mic(&retmin, cli_ctx, &message, &forged_mic,
                                NULL);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "Dummy signature accepted by gss_verify_mic "
                        "with GSS_C_INTEG_FLAG set\n");
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return ret;
}

int test_gssapi_cl(void)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    const char *username;
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc pwbuf;
    gss_buffer_desc nbuf;
    gss_OID_desc set_seqnum_oid = {
        GSS_NTLMSSP_SET_SEQ_NUM_OID_LENGTH,
        discard_const(GSS_NTLMSSP_SET_SEQ_NUM_OID_STRING)
    };
    gss_buffer_desc set_seqnum_buf;
    uint32_t app_seq_num;
    uint32_t retmin, retmaj;
    const char *msg = "Sample, signature checking, message.";
    gss_buffer_desc message = { strlen(msg), discard_const(msg) };
    int ret;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);

    username = getenv("TEST_USER_NAME");
    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }
    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin,
                                                (gss_name_t)gss_username,
                                                (gss_buffer_t)&pwbuf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    retmaj = gssntlm_acquire_cred(&retmin, (gss_name_t)gss_srvname,
                                  GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                  GSS_C_ACCEPT, &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_accept_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      GSS_C_CONF_FLAG |
                                          GSS_C_INTEG_FLAG |
                                          GSS_C_DATAGRAM_FLAG,
                                      0, GSS_C_NO_CHANNEL_BINDINGS,
                                      &srv_token, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &srv_token);

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred,
                                        &cli_token, GSS_C_NO_CHANNEL_BINDINGS,
                                        NULL, NULL, &srv_token,
                                        NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_accept_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);

    /* arbitrary seq number forced on the context */
    app_seq_num = 10;
    set_seqnum_buf.value = &app_seq_num;
    set_seqnum_buf.length = 4;
    retmaj = gssntlm_set_sec_context_option(&retmin, (gss_ctx_id_t *)&cli_ctx,
                                            &set_seqnum_oid,
                                            &set_seqnum_buf);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_set_sec_context_option(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_set_sec_context_option(&retmin, (gss_ctx_id_t *)&srv_ctx,
                                            &set_seqnum_oid,
                                            &set_seqnum_buf);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_set_sec_context_option(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_get_mic(&retmin, cli_ctx, 0, &message, &cli_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_get_mic(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_verify_mic(&retmin, srv_ctx, &message, &cli_token, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_verify_mic(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);

    retmaj = gssntlm_get_mic(&retmin, srv_ctx, 0, &message, &srv_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_get_mic(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_verify_mic(&retmin, cli_ctx, &message, &srv_token, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_verify_mic(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &srv_token);

    retmaj = gssntlm_wrap(&retmin, cli_ctx, 1, 0, &message, NULL, &cli_token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_wrap(cli) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_unwrap(&retmin, srv_ctx,
                            &cli_token, &srv_token, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_unwrap(srv) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (memcmp(message.value, srv_token.value, srv_token.length) != 0) {
        print_gss_error("sealing and unsealing failed to return the "
                        "same result",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);

    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);

    ret = 0;

done:
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    gss_release_buffer(&retmin, &cli_token);
    gss_release_buffer(&retmin, &srv_token);
    return ret;
}

int test_gssapi_rfc5801(void)
{
    gss_buffer_desc sasl_name = { 8, discard_const("GS2-NTLM") };
    gss_buffer_desc mech_name;
    gss_buffer_desc mech_desc;
    gss_OID oid;
    uint32_t retmin, retmaj;

    retmaj = gssntlm_inquire_mech_for_saslname(&retmin, &sasl_name, &oid);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_inquire_mech_for_saslname() failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    retmaj = gssntlm_inquire_saslname_for_mech(&retmin, oid, &sasl_name,
                                               &mech_name, &mech_desc);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_inquire_saslname_for_mech() failed!",
                        retmaj, retmin);
        return EINVAL;
    }

    if (strncmp(sasl_name.value, "GS2-NTLM", 8)) {
        fprintf(stderr, "Expected 'GS2-NTLM', got: '%.*s'\n",
                (int)sasl_name.length, (char *)sasl_name.value);
        return EINVAL;
    }

    if (strncmp(mech_name.value, "NTLM", 8)) {
        fprintf(stderr, "Expected 'NTLM', got: '%.*s'\n",
                (int)mech_name.length, (char *)mech_name.value);
        return EINVAL;
    }

    if (strncmp(mech_desc.value, "NTLM Mechanism", 8)) {
        fprintf(stderr, "Expected 'NTLM Mechanism', got: '%.*s'\n",
                (int)mech_desc.length, (char *)mech_desc.value);
        return EINVAL;
    }

    gss_release_buffer(&retmaj, &sasl_name);
    gss_release_buffer(&retmaj, &mech_name);
    gss_release_buffer(&retmaj, &mech_desc);
    return 0;
}

int test_gssapi_rfc5587(void)
{
    int ret = 0;
    gss_OID_set mech_attrs;
    gss_OID_set known_mech_attrs;
    uint32_t retmin, retmaj;

    retmaj = gssntlm_inquire_attrs_for_mech(&retmin, &gssntlm_oid,
                                            &mech_attrs, &known_mech_attrs);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_inquire_attrs_for_mech() failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    if (mech_attrs == GSS_C_NULL_OID_SET) {
        fprintf(stderr, "mech_attrs returned empty\n");
        ret = EINVAL;
        goto done;
    }

    if (known_mech_attrs == GSS_C_NULL_OID_SET) {
        fprintf(stderr, "known_mech_attrs returned empty\n");
        ret = EINVAL;
        goto done;
    }

    if (mech_attrs->count != 9) {
        fprintf(stderr, "expected 9 mech_attr oids, got %lu\n",
                mech_attrs->count);
        ret = EINVAL;
        goto done;
    }

#define CHECK_MA(A, X) \
do { \
    int i; \
    for (i = 0; i < A->count; i++) { \
        if ((A->elements[i].length == X->length) && \
            (memcmp(A->elements[i].elements, \
                    X->elements, X->length) == 0)) break; \
    } \
    if (i >= A->count) { \
        fprintf(stderr, #X " is missing from " #A " set\n"); \
        ret = EINVAL; \
        goto done; \
    } \
} while(0)

    CHECK_MA(mech_attrs, GSS_C_MA_MECH_CONCRETE);
    CHECK_MA(mech_attrs, GSS_C_MA_AUTH_INIT);
    CHECK_MA(mech_attrs, GSS_C_MA_INTEG_PROT);
    CHECK_MA(mech_attrs, GSS_C_MA_CONF_PROT);
    CHECK_MA(mech_attrs, GSS_C_MA_MIC);
    CHECK_MA(mech_attrs, GSS_C_MA_WRAP);
    CHECK_MA(mech_attrs, GSS_C_MA_OOS_DET);
    CHECK_MA(mech_attrs, GSS_C_MA_CBINDINGS);
    CHECK_MA(mech_attrs, GSS_C_MA_CTX_TRANS);

    if (known_mech_attrs->count != 27) {
        fprintf(stderr, "expected 27 known_mech_attr oids, got %lu\n",
                known_mech_attrs->count);
        ret = EINVAL;
        goto done;
    }

    CHECK_MA(known_mech_attrs, GSS_C_MA_MECH_CONCRETE);
    CHECK_MA(known_mech_attrs, GSS_C_MA_MECH_PSEUDO);
    CHECK_MA(known_mech_attrs, GSS_C_MA_MECH_COMPOSITE);
    CHECK_MA(known_mech_attrs, GSS_C_MA_MECH_NEGO);
    CHECK_MA(known_mech_attrs, GSS_C_MA_MECH_GLUE);
    CHECK_MA(known_mech_attrs, GSS_C_MA_NOT_MECH);
    CHECK_MA(known_mech_attrs, GSS_C_MA_DEPRECATED);
    CHECK_MA(known_mech_attrs, GSS_C_MA_NOT_DFLT_MECH);
    CHECK_MA(known_mech_attrs, GSS_C_MA_ITOK_FRAMED);
    CHECK_MA(known_mech_attrs, GSS_C_MA_AUTH_INIT);
    CHECK_MA(known_mech_attrs, GSS_C_MA_AUTH_TARG);
    CHECK_MA(known_mech_attrs, GSS_C_MA_AUTH_INIT_INIT);
    CHECK_MA(known_mech_attrs, GSS_C_MA_AUTH_TARG_INIT);
    CHECK_MA(known_mech_attrs, GSS_C_MA_AUTH_INIT_ANON);
    CHECK_MA(known_mech_attrs, GSS_C_MA_AUTH_TARG_ANON);
    CHECK_MA(known_mech_attrs, GSS_C_MA_DELEG_CRED);
    CHECK_MA(known_mech_attrs, GSS_C_MA_INTEG_PROT);
    CHECK_MA(known_mech_attrs, GSS_C_MA_CONF_PROT);
    CHECK_MA(known_mech_attrs, GSS_C_MA_MIC);
    CHECK_MA(known_mech_attrs, GSS_C_MA_WRAP);
    CHECK_MA(known_mech_attrs, GSS_C_MA_PROT_READY);
    CHECK_MA(known_mech_attrs, GSS_C_MA_REPLAY_DET);
    CHECK_MA(known_mech_attrs, GSS_C_MA_OOS_DET);
    CHECK_MA(known_mech_attrs, GSS_C_MA_CBINDINGS);
    CHECK_MA(known_mech_attrs, GSS_C_MA_PFS);
    CHECK_MA(known_mech_attrs, GSS_C_MA_COMPRESS);
    CHECK_MA(known_mech_attrs, GSS_C_MA_CTX_TRANS);

done:
    gss_release_oid_set(&retmin, &mech_attrs);
    gss_release_oid_set(&retmin, &known_mech_attrs);
    return ret;
}

static size_t random_in_range(size_t min_count, size_t max_count)
{
    return (random() % (max_count - min_count + 1) ) + min_count;
}

static size_t generate_random_sid_str(char *dst)
{
    /* At least 1, 15 at the most - according to SID format */
    size_t sub_auth_count = random_in_range(1, 15);
    size_t offs = sprintf(dst, "S-1-5");
    for (size_t i = 0; i < sub_auth_count; i++) {
        offs += sprintf(dst + offs, "-%lu", (unsigned long int)random());
    }
    return offs;
}

static size_t generate_random_sids_list(char *dst, size_t min_count,
                                        size_t max_count)
{
    size_t offs = 0;
    size_t count = random_in_range(min_count, max_count);
    for (size_t i = 0; i < count; i++) {
        offs += generate_random_sid_str(dst + offs);
        if (i < count - 1) {
            dst[offs] = ',';
        }
        offs++;
    }
    return offs;
}

static void generate_random_binary_blob(char *dst, size_t bytes_count)
{
    for (size_t i = 0; i < bytes_count; i++) {
        dst[i] = (char) (random() % 32); /* use non-printable characters */
    }
}

/* Low-level func with buffer ownership transfer
 * name - allocated string with the name of the attribute
 * value - allocated buffer with a value of size 'length'
 */
static int gssntlm_append_attr(const char *name, void *value,
                               size_t length, struct gssntlm_name *dst)
{
    size_t prev_attrs_count = gssntlm_get_attrs_count(dst->attrs);
    /* 1 for new attribute +1 for terminator entry */
    size_t new_attrs_count = prev_attrs_count + 2;
    struct gssntlm_name_attribute *attrs;

    if (!name || !value || !length || !dst) {
        return ERR_NOARG;
    }

    /* Increase buffer - if there was no any attributes before,
     * realloc is identical to malloc */
    attrs = realloc(dst->attrs,
                    new_attrs_count * sizeof(struct gssntlm_name_attribute));
    if (attrs == NULL) {
        return ENOMEM;
    }
    dst->attrs = attrs;

    attrs[prev_attrs_count].attr_name = strdup(name);
    if (attrs[prev_attrs_count].attr_name == NULL) {
        return ENOMEM;
    }
    attrs[prev_attrs_count].attr_value.value = malloc(length);
    if (attrs[prev_attrs_count].attr_value.value == NULL) {
        safefree(attrs[prev_attrs_count].attr_name);
        return ENOMEM;
    }
    memcpy(attrs[prev_attrs_count].attr_value.value, value, length);
    attrs[prev_attrs_count].attr_value.length = length;

    /* terminate array */
    attrs[prev_attrs_count + 1].attr_name = NULL;

    return 0;
}

static int append_sids_list_attr(const char *urn, size_t min_count,
                                 size_t max_count, struct gssntlm_name *name,
                                 size_t *length)
{
    int ret;
    /* WBC_SID_STRING_BUFLEN is defined in wbclient.h
     * we don't want to include here, so we use any value larger than that */
    const size_t sid_str_alloc_size = 256;
    char *str = malloc(max_count * sid_str_alloc_size);
    if (!str) {
        return ENOMEM;
    }
    *length = generate_random_sids_list(str, min_count, max_count);
    /* append zero terminated string for ease of string handling */
    ret = gssntlm_append_attr(urn, str, strlen(str) + 1, name);
    free(str);
    return ret;
}

static int append_binary_attr(const char *urn, size_t length,
                              struct gssntlm_name *name)
{
    char rndbuf[length];
    int ret;
    generate_random_binary_blob(rndbuf, length);
    ret = gssntlm_append_attr(urn, rndbuf, length, name);
    return ret;
}

int test_gssapi_rfc6680(void)
{
    static const char *urns[] = { "urn:gssntlmssp:sids", "a", "attr1", "attr2",
                                  "attr", /* should not match attrN */
                                  "urn:test", "urn:even:more"};
    const size_t urns_count = sizeof(urns) / sizeof(*urns);
    const char *username;
    gss_buffer_desc nbuf, abuf, vbuf;
    gss_name_t gss_username = NULL;
    gss_name_t gss_username_copy = NULL;
    gss_buffer_set_t aset = NULL;
    uint32_t retmin, retmaj;
    int ret = 0;
    size_t generated_len[urns_count];
    memset(generated_len, 0, sizeof(generated_len));
    struct gssntlm_cred user_cred = { 0 };
    struct gssntlm_cred *imp_cred = NULL;
    gss_buffer_desc exp_buffer = { 0 };

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);

    username = getenv("TEST_USER_NAME");
    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }
    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* This test is designed to check memory allocation/relase and copying
     * for attached attributes in gssntlm_name structure */
    for (size_t i = 0; i < urns_count; i++) {
        /* Copy gss_name before new attribute is attached */
        retmaj = gss_duplicate_name(&retmin, gss_username,
                                    &gss_username_copy);
        if (retmaj != GSS_S_COMPLETE) {
            print_gss_error("gss_duplicate_name(username->"
                                                "username_noattr_copy) failed!",
                                                retmaj, retmin);
            ret = EINVAL;
            goto done;
        }

        /* Release original name to make sure we don't have any references
         * from copy to original instance */
        retmaj = gss_release_name(&retmin, &gss_username);
        if (retmaj != GSS_S_COMPLETE) {
            print_gss_error("gss_release_name(username) failed!",
                            retmaj, retmin);
            ret = EINVAL;
            goto done;
        }

        /* Just swap the names */
        gss_username = gss_username_copy;
        gss_username_copy = NULL;

        /* Test both textual (sids_list) and binary attributes */
        if (i % 2 == 0) {
            static const int MAX_SIDS_IN_LIST_COUNT = 1000;
            size_t min_count = i + 1;
            /* Use progressive size of attribute, starting from small
             * and finishing with maximal possible size */
            size_t max_count = min_count +
                (i * (MAX_SIDS_IN_LIST_COUNT - min_count)) / (urns_count - 1);
            ret = append_sids_list_attr(urns[i], min_count, max_count,
                                        (struct gssntlm_name *)gss_username,
                                        &generated_len[i]);
        } else {
            /* some prime numbers to make allocation ill-aligned */
            generated_len[i] = 1021 + i * 997;

            ret = append_binary_attr(urns[i], generated_len[i],
                                     (struct gssntlm_name *)gss_username);
        }
        if (ret) goto done;

        /* Check gss_get_name_attribute API */
        for (size_t j = 0; j < urns_count; j++) {
            abuf.length = strlen(urns[j]);
            abuf.value = discard_const(urns[j]);

            retmaj = gss_get_name_attribute(&retmin, gss_username, &abuf, NULL,
                                            NULL, &vbuf, NULL, NULL);
            /* All attrs up to i-th should be found, the rest - absent */
            if ((j <= i) && (retmaj != GSS_S_COMPLETE)) {
                print_gss_error("gss_get_name_attribute(username) failed!",
                                                    retmaj, retmin);
                ret = EINVAL;
                goto done;
            } else if (( j > i) &&
                       ((retmaj != GSS_S_UNAVAILABLE) || (retmin != ENOENT))) {
                print_gss_error("gss_get_name_attribute(username) not failed "
                                "properly for undefined attr!", retmaj, retmin);
                ret = EINVAL;
                goto done;
            }
            if (retmaj == GSS_S_COMPLETE) {
                /* Check the length of found attrs */
                if (vbuf.length != generated_len[j]) {
                    fprintf(stderr, "gss_get_name_attribute() returned "
                            "mismatched attr len for attr=%s\n", urns[j]);
                    ret = EINVAL;
                    goto done;
                }

                retmaj = gss_release_buffer(&retmin, &vbuf);
                if (retmaj != GSS_S_COMPLETE) {
                    print_gss_error("gss_release_buffer(vbuf) failed!", retmaj,
                                    retmin);
                    ret = EINVAL;
                    goto done;
                }
            }
        }

        /* Check gss_inquire_name API */
        retmaj = gss_inquire_name(&retmin, gss_username, NULL, NULL, &aset);
        if (retmaj != GSS_S_COMPLETE) {
            print_gss_error("gss_inquire_name(username) failed!", retmaj,
                            retmin);
            ret = EINVAL;
            goto done;
        }

        /* Check amount of returned attributes */
        if (aset->count != i + 1) {
            fprintf(stderr, "gss_inquire_name() returned "
                    "wrong attrs count=%lu for pass #%lu\n", aset->count,
                    i + 1);
            ret = EINVAL;
            goto done;
        }

        /* Check that all returned buffers can be read properly */
        for (size_t k = 0; k < aset->count; k++) {
            for (size_t offs = 0; offs < aset->elements[k].length; offs++) {
                char c = ((char*)aset->elements[k].value)[offs];
                (void)c;
            }
        }

        /* Basic check for all returned attrs by matching their size */
        for (size_t k = 0; k < aset->count; k++) {
            int attr_found = 0;
            for (size_t m = 0; m <= i; m++) {
                size_t urn_m_len = strlen(urns[m]);
                if (aset->elements[k].length > urn_m_len &&
                    strncmp(urns[m], aset->elements[k].value, urn_m_len) == 0 &&
                    ((char*)aset->elements[k].value)[urn_m_len] == '=') {
                    if (aset->elements[k].length !=
                        urn_m_len + generated_len[m] + 2) {

                        fprintf(stderr, "gss_inquire_name() returned wrong attr len=%lu"
                                "for attr=%s\n", aset->elements[k].length, urns[m]);
                        ret = EINVAL;
                        goto done;
                    } else {
                        attr_found = 1;
                        break;
                    }
                }
            }
            if (!attr_found) {
                fprintf(stderr, "gss_inquire_name() returned "
                        "unextected attr[%lu]!", k);
                ret = EINVAL;
                goto done;
            }
        }

        retmaj = gss_release_buffer_set(&retmin, &aset);
        if (retmaj != GSS_S_COMPLETE) {
            print_gss_error("gss_release_buffer_set(aset) failed!", retmaj,
                            retmin);
            ret = EINVAL;
            goto done;
        }
    }

    /* test import/export of name with attributes via import/export of
     * crafted user credentials */
    user_cred.type = GSSNTLM_CRED_USER;
    user_cred.cred.user.user = *(struct gssntlm_name *)gss_username;

    retmaj = gssntlm_export_cred(&retmin, (gss_cred_id_t)&user_cred,
                                 &exp_buffer);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_export_cred() failed!", retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* and now try to import back */
    retmaj = gssntlm_import_cred(&retmin, &exp_buffer,
                                 (gss_cred_id_t *)&imp_cred);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_cred() failed!", retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* Check gss_inquire_name API still returns the right number of
     * attribnutes */
    retmaj = gss_inquire_name(&retmin, (gss_name_t)&imp_cred->cred.user.user,
                              NULL, NULL, &aset);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gss_inquire_name(imp_cred->name) failed!", retmaj,
                        retmin);
        ret = EINVAL;
        goto done;
    }

    /* Check amount of returned attributes */
    if (aset->count != urns_count) {
        fprintf(stderr, "gss_inquire_name() returned "
                "wrong attrs count=%lu for pass #%lu\n", aset->count,
                urns_count);
        ret = EINVAL;
        goto done;
    }

done:
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_username_copy);
    gss_release_buffer(&retmin, &vbuf);
    gss_release_buffer_set(&retmin, &aset);
    gss_release_buffer(&retmin, &exp_buffer);
    gssntlm_release_cred(&retmin, (gss_cred_id_t *)&imp_cred);

    return ret;
}

/* test with data from Jordan Borean, the DC apparently has a zero key */
int test_ZERO_LMKEY(struct ntlm_ctx *ctx)
{
    struct ntlm_key lmowf = { .data = {0}, .length = 16 };
    struct ntlm_key ntowf = { .length = 16 };
    struct ntlm_key sessionkey = { .length = 16 };
    struct ntlm_key result = { .length = 16 };
    const char *password = "VagrantPass1";
    uint8_t serverChallenge[] = {
        0x45, 0x56, 0xB5, 0x69, 0xC9, 0x53, 0x6A, 0x31
    };
    struct ntlm_key MS_SessionKey = {
        .data = {
            0x5F, 0xFA, 0x2B, 0xF7, 0x27, 0xAD, 0xD1, 0x01,
            0xC2, 0x6C, 0xF2, 0xE6, 0xC1, 0x13, 0xBD, 0x6D
        },
        .length = 16
    };
    uint8_t LM_Response[] = {
        0x8B, 0xFC, 0xFE, 0xD5, 0xA3, 0x6D, 0x25, 0x13,
        0x86, 0xCC, 0x38, 0xDE, 0x78, 0xBA, 0xE1, 0x62,
        0x24, 0xC5, 0x2F, 0xD7, 0x35, 0x35, 0x5E, 0x24
    };
    struct ntlm_buffer lm_response = {
        .data = LM_Response,
        .length = 24
    };
    int ret;

    ret = NTOWFv1(password, &ntowf);
    if (ret) return ret;
    ret = ntlm_session_base_key(&ntowf, &sessionkey);
    if (ret) return ret;

    ret = KXKEY(ctx, false, true, false, serverChallenge, &lmowf,
                &sessionkey, &lm_response, &result);
    if (ret) return ret;

    return test_keys("results", &MS_SessionKey, &result);
}

int test_LMOWFv1_upcase(struct ntlm_ctx *ctx)
{
    /* A password whose OEM upper-case form is longer than the 15 byte
     * scratch buffer used by LMOWFv1() (7 x U+0149, which upper-cases to
     * 21 bytes). The upper-case conversion then has to allocate its own
     * buffer and the scratch buffer is never filled, so the key must not
     * be derived from it. */
    const char *expand = "\xC5\x89\xC5\x89\xC5\x89\xC5\x89"
                         "\xC5\x89\xC5\x89\xC5\x89";
    /* A password that upper-cases to fewer bytes than the input (3 x the
     * "ff" ligature U+FB00 -> "FFFFFF"), to check the padding is anchored
     * at the converted length, not the input length. */
    const char *shrink = "\xEF\xAC\x80\xEF\xAC\x80\xEF\xAC\x80";
    struct ntlm_key result = { .length = 16 };
    struct ntlm_key shrunk = { .length = 16 };
    struct ntlm_key plain = { .length = 16 };
    int ret;

    ret = LMOWFv1(expand, &result);
    if (ret == 0) {
        fprintf(stderr, "LMOWFv1 accepted an over-long upper-case password\n");
        return EINVAL;
    }

    ret = LMOWFv1(shrink, &shrunk);
    if (ret) return ret;
    ret = LMOWFv1("FFFFFF", &plain);
    if (ret) return ret;

    return test_keys("results", &plain, &shrunk);
}

int test_NTOWF_UTF16(struct ntlm_ctx *ctx)
{
    const char *passwd = "Pass\xF0\x9D\x84\x9E";
    struct ntlm_key expected = {
        .data = {
            0x0d, 0x72, 0xdd, 0xde, 0xdd, 0xba, 0xe5, 0xff,
            0x24, 0x48, 0x20, 0xe0, 0x72, 0x41, 0x3b, 0x90
        },
        .length = 16
    };
    struct ntlm_key result = { .length = 16 };
    int ret;

    ret = NTOWFv1(passwd, &result);
    if (ret) return ret;

    return test_keys("results", &expected, &result);
}

int test_ACQ_NO_NAME(void)
{
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_key_value_element_desc cred_file = {
        .key = GSS_NTLMSSP_CS_KEYFILE,
        .value = TEST_USER_FILE
    };
    gss_key_value_set_desc cred_store = {
        .elements = &cred_file,
        .count = 1
    };
    uint32_t retmin, retmaj;
    int ret;

    retmaj = gssntlm_acquire_cred_from(&retmin, NULL, GSS_C_NO_NAME,
                                       GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                       GSS_C_INITIATE, &cred_store,
                                       &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_from(cred_store) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    gssntlm_release_cred(&retmin, &cli_cred);
    return ret;
}

/* The password passed to gss_acquire_cred_with_password() is a counted
 * buffer, callers are not required to NUL terminate it */
int test_ACQ_password_length(void)
{
    const char *username = "TESTDOM\\testuser";
    const char *password = "testpassword";
    struct gssntlm_cred *ref_cred = NULL;
    struct gssntlm_cred *cred = NULL;
    gss_name_t gss_username = NULL;
    gss_buffer_desc nbuf;
    gss_buffer_desc pwbuf;
    size_t pwlen = strlen(password);
    char *unterminated = NULL;
    uint32_t retmin, retmaj;
    int ret = EINVAL;

    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf, GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        goto done;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = pwlen;
    retmaj = gssntlm_acquire_cred_with_password(&retmin, gss_username,
                                                &pwbuf, GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                (gss_cred_id_t *)&ref_cred,
                                                NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        goto done;
    }

    /* same password, followed by bytes that are not part of it */
    unterminated = malloc(pwlen + 8);
    if (unterminated == NULL) {
        goto done;
    }
    memcpy(unterminated, password, pwlen);
    memcpy(&unterminated[pwlen], "XXXXXXX", 8);

    pwbuf.value = unterminated;
    pwbuf.length = pwlen;
    retmaj = gssntlm_acquire_cred_with_password(&retmin, gss_username,
                                                &pwbuf, GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                (gss_cred_id_t *)&cred,
                                                NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        goto done;
    }

    if (cred->cred.user.nt_hash.length != 16 ||
        memcmp(cred->cred.user.nt_hash.data,
               ref_cred->cred.user.nt_hash.data, 16) != 0) {
        fprintf(stderr, "NT hash was derived past the end of the "
                        "password buffer!\n");
        goto done;
    }

    /* a buffer with no data at all is not a password */
    gssntlm_release_cred(&retmin, (gss_cred_id_t *)&cred);
    pwbuf.value = NULL;
    pwbuf.length = 0;
    retmaj = gssntlm_acquire_cred_with_password(&retmin, gss_username,
                                                &pwbuf, GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                (gss_cred_id_t *)&cred,
                                                NULL, NULL);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "an empty password buffer was accepted!\n");
        goto done;
    }

    ret = 0;

done:
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_cred(&retmin, (gss_cred_id_t *)&ref_cred);
    gssntlm_release_cred(&retmin, (gss_cred_id_t *)&cred);
    free(unterminated);
    return ret;
}

/* A user credential carries the NT (and possibly LM) hash in a fixed 16 byte
 * array, so importing it back must copy into that array and report the
 * exported length */
int test_cred_export_import(void)
{
    const char *username = "TESTDOM\\testuser";
    const char *password = "testpassword";
    struct gssntlm_cred *cred = NULL;
    struct gssntlm_cred *imp_cred = NULL;
    gss_name_t gss_username = NULL;
    gss_buffer_desc nbuf;
    gss_buffer_desc pwbuf;
    gss_buffer_desc token = { 0 };
    uint32_t retmin, retmaj;
    int ret = EINVAL;

    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf, GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        goto done;
    }

    pwbuf.value = discard_const(password);
    pwbuf.length = strlen(password);
    retmaj = gssntlm_acquire_cred_with_password(&retmin, gss_username,
                                                &pwbuf, GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                (gss_cred_id_t *)&cred,
                                                NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_with_password failed!",
                        retmaj, retmin);
        goto done;
    }

    if (cred->cred.user.nt_hash.length != 16) {
        fprintf(stderr, "credential has no NT hash to export!\n");
        goto done;
    }

    retmaj = gssntlm_export_cred(&retmin, (gss_cred_id_t)cred, &token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_export_cred() failed!", retmaj, retmin);
        goto done;
    }

    retmaj = gssntlm_import_cred(&retmin, &token,
                                 (gss_cred_id_t *)&imp_cred);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_cred() failed!", retmaj, retmin);
        goto done;
    }

    if (imp_cred->cred.user.nt_hash.length !=
            cred->cred.user.nt_hash.length ||
        memcmp(imp_cred->cred.user.nt_hash.data,
               cred->cred.user.nt_hash.data,
               cred->cred.user.nt_hash.length) != 0) {
        fprintf(stderr, "imported credential has the wrong NT hash!\n");
        goto done;
    }

    if (imp_cred->cred.user.lm_hash.length !=
            cred->cred.user.lm_hash.length ||
        memcmp(imp_cred->cred.user.lm_hash.data,
               cred->cred.user.lm_hash.data,
               cred->cred.user.lm_hash.length) != 0) {
        fprintf(stderr, "imported credential has the wrong LM hash!\n");
        goto done;
    }

    ret = 0;

done:
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_cred(&retmin, (gss_cred_id_t *)&cred);
    gssntlm_release_cred(&retmin, (gss_cred_id_t *)&imp_cred);
    gss_release_buffer(&retmin, &token);
    return ret;
}

/* Runs a whole exchange with the client at LM_COMPAT_LEVEL 0 and returns the
 * status of the last accept call, or GSS_S_CONTINUE_NEEDED if it was not
 * reached */
static uint32_t placeholder_lm_exchange(const char *username,
                                        const char *password)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc neg = { 0 };
    gss_buffer_desc chal = { 0 };
    gss_buffer_desc auth = { 0 };
    gss_buffer_desc out = { 0 };
    gss_key_value_element_desc cred_file = {
        .key = GSS_NTLMSSP_CS_KEYFILE,
        .value = TEST_NO_LM_HASH_FILE
    };
    gss_key_value_set_desc cred_store = {
        .elements = &cred_file,
        .count = 1
    };
    gss_name_t user = GSS_C_NO_NAME;
    gss_name_t srv = GSS_C_NO_NAME;
    gss_buffer_desc buf;
    uint32_t retmaj, retmin;
    uint32_t result = GSS_S_CONTINUE_NEEDED;
    uint32_t req = GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG;

    setenv("LM_COMPAT_LEVEL", "0", 1);

    buf.value = discard_const(username);
    buf.length = strlen(buf.value);
    retmaj = gssntlm_import_name(&retmin, &buf, GSS_C_NT_USER_NAME, &user);
    if (retmaj != GSS_S_COMPLETE) goto done;

    buf.value = discard_const("test@testserver");
    buf.length = strlen(buf.value);
    retmaj = gssntlm_import_name(&retmin, &buf, GSS_C_NT_HOSTBASED_SERVICE,
                                 &srv);
    if (retmaj != GSS_S_COMPLETE) goto done;

    buf.value = discard_const(password);
    buf.length = strlen(buf.value);
    retmaj = gssntlm_acquire_cred_with_password(&retmin, user, &buf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    retmaj = gssntlm_acquire_cred_from(&retmin, NULL, srv,
                                       GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                       GSS_C_ACCEPT, &cred_store,
                                       &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx, srv,
                                      GSS_C_NO_OID, req, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &neg,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;

    setenv("LM_COMPAT_LEVEL", "1", 1);
    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred, &neg,
                                        GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                        &chal, NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;

    setenv("LM_COMPAT_LEVEL", "0", 1);
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx, srv,
                                      GSS_C_NO_OID, req, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS, &chal, NULL,
                                      &auth, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    setenv("LM_COMPAT_LEVEL", "1", 1);
    result = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred, &auth,
                                        GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                        &out, NULL, NULL, NULL);

done:
    gss_release_buffer(&retmin, &neg);
    gss_release_buffer(&retmin, &chal);
    gss_release_buffer(&retmin, &auth);
    gss_release_buffer(&retmin, &out);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &user);
    gssntlm_release_name(&retmin, &srv);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return result;
}

/* An all-zero LM hash and the LM hash of the empty password both mean that
 * there is no LM hash, and must not be accepted as a credential */
/* The export buffer starts at 4K and is replaced by a larger one when needed,
 * check that what was already stored in it is carried over. */
int test_export_large_context(void)
{
    struct gssntlm_ctx *ctx;
    struct ntlm_signseal_state state;
    struct ntlm_key session_key = { .length = 16 };
    gss_ctx_id_t handle = GSS_C_NO_CONTEXT;
    gss_buffer_desc token = { 0 };
    const size_t wks_len = 5000;
    uint32_t retmaj, retmin;
    int ret = EINVAL;

    memset(session_key.data, 0x5a, 16);

    ctx = calloc(1, sizeof(struct gssntlm_ctx));
    if (!ctx) return ENOMEM;
    handle = (gss_ctx_id_t)ctx;

    if (ntlm_init_ctx(&ctx->ntlm)) goto done;
    ctx->role = GSSNTLM_CLIENT;
    ctx->stage = NTLMSSP_STAGE_DONE;
    ctx->neg_flags = NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL |
                     NTLMSSP_NEGOTIATE_128 |
                     NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY;
    ctx->exported_session_key = session_key;
    if (ntlm_signseal_keys(ctx->neg_flags, true, &session_key,
                           &ctx->crypto_state)) {
        goto done;
    }

    /* two fields that do not fit together in the initial buffer */
    ctx->workstation = malloc(wks_len + 1);
    ctx->nego_msg.data = malloc(wks_len);
    if (!ctx->workstation || !ctx->nego_msg.data) goto done;
    memset(ctx->workstation, 'w', wks_len);
    ctx->workstation[wks_len] = '\0';
    memset(ctx->nego_msg.data, 'n', wks_len);
    ctx->nego_msg.length = wks_len;

    /* only the keys are compared, the handles are gone after the export */
    state = ctx->crypto_state;

    retmaj = gssntlm_export_sec_context(&retmin, &handle, &token);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_export_sec_context failed!",
                        retmaj, retmin);
        goto done;
    }

    retmaj = gssntlm_import_sec_context(&retmin, &token, &handle);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_sec_context failed!",
                        retmaj, retmin);
        goto done;
    }
    ctx = (struct gssntlm_ctx *)handle;

    if (!ctx->workstation || strlen(ctx->workstation) != wks_len ||
        strspn(ctx->workstation, "w") != wks_len ||
        ctx->nego_msg.length != wks_len ||
        ctx->nego_msg.data[0] != 'n' ||
        ctx->nego_msg.data[wks_len - 1] != 'n' ||
        memcmp(ctx->exported_session_key.data, session_key.data, 16) != 0 ||
        memcmp(ctx->crypto_state.send.sign_key.data,
               state.send.sign_key.data, 16) != 0 ||
        memcmp(ctx->crypto_state.recv.seal_key.data,
               state.recv.seal_key.data, 16) != 0) {
        fprintf(stderr, "Imported context differs from the exported one\n");
        goto done;
    }

    ret = 0;

done:
    gss_release_buffer(&retmin, &token);
    gssntlm_delete_sec_context(&retmin, &handle, NULL);
    return ret;
}

int test_placeholder_lm_hash(void)
{
    const struct {
        const char *username;
        const char *password;
        bool accept;
    } tests[] = {
        /* the LM hash of a password longer than 14 characters is all zeros */
        { "zerolmuser", "not-the-right-password", false },
        { "emptylmuser", "", false },
        { "zerolmuser", "testpassword", true },
        { "emptylmuser", "testpassword", true },
    };
    char *old_lvl = NULL;
    uint32_t retmaj;
    int ret = 0;

    if (getenv("LM_COMPAT_LEVEL")) {
        old_lvl = strdup(getenv("LM_COMPAT_LEVEL"));
    }

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        retmaj = placeholder_lm_exchange(tests[i].username, tests[i].password);
        if (retmaj == GSS_S_CONTINUE_NEEDED ||
            (retmaj == GSS_S_COMPLETE) != tests[i].accept) {
            fprintf(stderr, "%s with password '%s': unexpected status %x\n",
                    tests[i].username, tests[i].password, retmaj);
            ret = EINVAL;
        }
    }

    if (old_lvl) {
        setenv("LM_COMPAT_LEVEL", old_lvl, 1);
        free(old_lvl);
    } else {
        unsetenv("LM_COMPAT_LEVEL");
    }
    return ret;
}

int test_ACQ_disabled_user(void)
{
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_key_value_element_desc cred_file = {
        .key = GSS_NTLMSSP_CS_KEYFILE,
        .value = TEST_DISABLED_USER_FILE
    };
    gss_key_value_set_desc cred_store = {
        .elements = &cred_file,
        .count = 1
    };
    gss_name_t gss_username = NULL;
    gss_buffer_desc nbuf;
    uint32_t retmin, retmaj;
    int ret;

    /* an smbpasswd entry with the D account flag must not be used */
    nbuf.value = discard_const("disableduser");
    nbuf.length = strlen(nbuf.value);
    retmaj = gssntlm_import_name(&retmin, &nbuf, GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(disableduser) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred_from(&retmin, NULL, gss_username,
                                       GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                       GSS_C_INITIATE, &cred_store,
                                       &cli_cred, NULL, NULL);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "Credentials acquired for a disabled user!\n");
        ret = EINVAL;
        goto done;
    }

    gssntlm_release_name(&retmin, &gss_username);

    /* while an enabled entry in the same file still works */
    nbuf.value = discard_const("testuser");
    nbuf.length = strlen(nbuf.value);
    retmaj = gssntlm_import_name(&retmin, &nbuf, GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(testuser) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_acquire_cred_from(&retmin, NULL, gss_username,
                                       GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                       GSS_C_INITIATE, &cred_store,
                                       &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred_from(testuser) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_cred(&retmin, &cli_cred);
    return ret;
}

int test_import_name(void)
{
    struct {
        const char *name;
        const char *username;
        const char *domain;
        uint32_t error;
    } name_test[] = {
        { "foo", "foo", NULL, 0 },
        { "BAR\\foo", "foo", "BAR", 0 },
        { "foo@BAR", "foo", "BAR", 0 },
        { "foo\\@bar.baz", "foo@bar.baz", NULL, 0 },
        { "foo\\@bar.baz@BAR", "foo@bar.baz", "BAR", 0 },
        { "\\foo@bar.baz", "foo@bar.baz", "", 0 },
        { "BAR\\foo@bar.baz", "foo@bar.baz", "BAR", 0 },
        { "BAR@baz\\foo@bar.baz", "foo@bar.baz", "BAR@baz", 0 },
        { "BAR@baz\\@foo@bar.baz", NULL, NULL, GSS_S_FAILURE },
        { "BAR\\foo\\@bar.baz", NULL, NULL, GSS_S_FAILURE },
        { "foo@bar\\@baz", NULL, NULL, GSS_S_FAILURE },
        { NULL, NULL, NULL, 0 }
    };
    int ret = 0;

    for (int i = 0; name_test[i].name != NULL; i++) {
        struct gssntlm_name *gss_username = NULL;
        gss_buffer_desc username;
        uint32_t retmin, retmaj;
        bool failed = false;

        username.value = discard_const(name_test[i].name);
        username.length = strlen(username.value);

        retmaj = gssntlm_import_name(&retmin, &username,
                                     GSS_C_NT_USER_NAME,
                                     (gss_name_t *)&gss_username);
        if (retmaj != name_test[i].error) {
            failed = true;
        } else if (retmaj == GSS_S_COMPLETE) {
            if ((gss_username->data.user.name == NULL &&
                 name_test[i].username != NULL) ||
                (name_test[i].username == NULL &&
                 gss_username->data.user.name != NULL) ||
                (gss_username->data.user.name != NULL &&
                 name_test[i].username != NULL &&
                 strcmp(gss_username->data.user.name,
                        name_test[i].username) != 0)) {
                failed = true;
            }
            if ((gss_username->data.user.domain == NULL &&
                 name_test[i].domain != NULL) ||
                (name_test[i].domain == NULL &&
                 gss_username->data.user.domain != NULL) ||
                (gss_username->data.user.domain != NULL &&
                 name_test[i].domain != NULL &&
                 strcmp(gss_username->data.user.domain,
                        name_test[i].domain) != 0)) {
                failed = true;
            }
        }

        if (failed) {
            fprintf(stderr, "gssntlm_import_name(%s) failed!\n",
                    name_test[i].name);
            fprintf(stderr, "Expected: [%s]\\[%s]\n",
                    name_test[i].domain, name_test[i].username);
            if (gss_username) {
                fprintf(stderr, "Obtained: [%s]\\[%s]\n",
                                gss_username->data.user.domain,
                                gss_username->data.user.name);
            }
            if (retmaj) {
                print_gss_error("Function returned error.", retmaj, retmin);
            } else {
                fprintf(stderr, "Expected error: %d", (int)name_test[i].error);
                fflush(stderr);
            }

            ret++;
        }

        gssntlm_release_name(&retmin, (gss_name_t *)&gss_username);
    }

    return ret;
}

int test_hostbased_name(void)
{
    char hostname[HOST_NAME_MAX + 1] = { 0 };
    struct {
        const char *input;
        const char *name;
        const char *spn_svc;
        const char *spn_name;
        size_t spn_svc_len;
    } hostbased_test[] = {
        { "HTTP", hostname, "HTTP/", hostname, 5 },
        { "HTTP@foo.bar", "foo.bar", "HTTP/", "foo.bar", 5 },
        { "@foo.bar", "foo.bar", NULL, NULL, 0 },
        { "@", hostname, NULL, NULL, 0 },
        { "", hostname, NULL, NULL, 0 },
        { NULL, NULL, NULL, NULL, 0 }
    };
    int ret = 0;

    /* get hostname to verify results */
    ret = gethostname(hostname, HOST_NAME_MAX);
    if (ret) {
        fprintf(stderr, "Test: test_hostbased_name failed to get hostname\n");
    }

    for (int i = 0; hostbased_test[i].input != NULL; i++) {
        struct gssntlm_name *gss_host_name = NULL;
        gss_buffer_desc host_name;
        uint32_t retmin, retmaj;
        bool failed = false;

        host_name.value = discard_const(hostbased_test[i].input);
        host_name.length = strlen(host_name.value);

        retmaj = gssntlm_import_name(&retmin, &host_name,
                                     GSS_C_NT_HOSTBASED_SERVICE,
                                     (gss_name_t *)&gss_host_name);
        if (retmaj == GSS_S_COMPLETE) {
            if ((gss_host_name->type != GSSNTLM_NAME_SERVER) ||
                (strcmp(hostbased_test[i].name,
                        gss_host_name->data.server.name) != 0)) {
                failed = true;
            }
            if (hostbased_test[i].spn_svc_len != 0) {
                if ((strncmp(hostbased_test[i].spn_svc,
                            gss_host_name->data.server.spn,
                            hostbased_test[i].spn_svc_len) != 0) ||
                    (strcmp(hostbased_test[i].spn_name,
                            gss_host_name->data.server.spn +
                            hostbased_test[i].spn_svc_len) != 0)) {
                    failed = true;
                }
            }
        } else {
            failed = true;
        }

        if (failed) {
            fprintf(stderr, "gssntlm_import_name(%s) failed!\n",
                    hostbased_test[i].input);
            fprintf(stderr, "Expected: [%s%s]\n",
                    hostbased_test[i].spn_svc, hostbased_test[i].spn_name);
            if (gss_host_name) {
                fprintf(stderr, "Obtained: [%s]+[%s]\n",
                                gss_host_name->data.server.spn,
                                gss_host_name->data.server.name);
            }
            if (retmaj != GSS_S_COMPLETE) {
                print_gss_error("Function returned error.", retmaj, retmin);
            }
            fflush(stderr);

            ret++;
        }

        gssntlm_release_name(&retmin, (gss_name_t *)&gss_host_name);
    }

    return ret;
}

/* A malicious server can repeat a string AV pair in target_info; the
 * previous value must not be leaked (run under ASan to see the leak) */
int test_dup_av_pair(struct ntlm_ctx *ctx)
{
    /* AvId 2 is MsvAvNbDomainName and AvId 0 is MsvAvEOL (MS-NLMP) */
    uint8_t raw[] = {
        2, 0, 2, 0, 'A', 0,
        2, 0, 2, 0, 'B', 0,
        0, 0, 0, 0
    };
    struct ntlm_buffer buf = { raw, sizeof(raw) };
    char *nb_domain = NULL;
    int ret;

    ret = ntlm_decode_target_info(ctx, &buf, NULL, &nb_domain, NULL, NULL,
                                  NULL, NULL, NULL, NULL, NULL, NULL);
    if (ret) return ret;

    if (!nb_domain || strcmp(nb_domain, "B") != 0) {
        ret = EINVAL;
    }
    free(nb_domain);
    return ret;
}

int test_display_names(void)
{
    char hostname[HOST_NAME_MAX + 1] = { 0 };
    struct {
        const char *input;
        gss_OID type;
        const char *display; /* NULL means the import must fail */
    } name_test[] = {
        /* server names without a service have no SPN */
        { "", GSS_C_NT_HOSTBASED_SERVICE, hostname },
        { "@", GSS_C_NT_HOSTBASED_SERVICE, hostname },
        { "@foo.bar", GSS_C_NT_HOSTBASED_SERVICE, "foo.bar" },
        { "HTTP@foo.bar", GSS_C_NT_HOSTBASED_SERVICE, "HTTP/foo.bar" },
        /* user names with neither a user nor a domain part */
        { "", GSS_C_NT_USER_NAME, NULL },
        { "\\", GSS_C_NT_USER_NAME, NULL },
        { "@", GSS_C_NT_USER_NAME, NULL },
        /* domain-only user names (wildcards for credential lookups) */
        { "D\\", GSS_C_NT_USER_NAME, "D\\" },
        { "@dom", GSS_C_NT_USER_NAME, "dom\\" },
        { NULL, NULL, NULL }
    };
    int ret = 0;

    if (gethostname(hostname, HOST_NAME_MAX) != 0) {
        fprintf(stderr, "Test: test_display_names failed to get hostname\n");
        return 1;
    }

    for (int i = 0; name_test[i].input != NULL; i++) {
        gss_name_t name = GSS_C_NO_NAME;
        gss_buffer_desc in;
        gss_buffer_desc out = GSS_C_EMPTY_BUFFER;
        uint32_t retmin, retmaj;

        in.value = discard_const(name_test[i].input);
        in.length = strlen(in.value);

        retmaj = gssntlm_import_name(&retmin, &in, name_test[i].type, &name);
        if (name_test[i].display == NULL) {
            if (retmaj == GSS_S_COMPLETE) {
                fprintf(stderr, "gssntlm_import_name([%s]) should fail\n",
                        name_test[i].input);
                gssntlm_release_name(&retmin, &name);
                ret++;
            }
            continue;
        }
        if (retmaj != GSS_S_COMPLETE) {
            print_gss_error("gssntlm_import_name failed!", retmaj, retmin);
            ret++;
            continue;
        }

        retmaj = gssntlm_display_name(&retmin, name, &out, NULL);
        if (retmaj != GSS_S_COMPLETE ||
            strcmp(out.value, name_test[i].display) != 0) {
            fprintf(stderr, "gssntlm_display_name(%s): expected [%s]\n",
                    name_test[i].input, name_test[i].display);
            ret++;
        }
        gss_release_buffer(&retmin, &out);

        /* a domain-only name does not map to a local user */
        if (name_test[i].type == GSS_C_NT_USER_NAME) {
            retmaj = gssntlm_localname(&retmin, name, GSS_C_NO_OID, &out);
            if (retmaj == GSS_S_COMPLETE) {
                fprintf(stderr, "gssntlm_localname(%s) should fail\n",
                        name_test[i].input);
                ret++;
            }
            gss_release_buffer(&retmin, &out);
        }
        gssntlm_release_name(&retmin, &name);
    }

    return ret;
}

int test_uid_names(void)
{
    struct passwd *pw;
    char struid[12];
    uid_t uid = getuid();
    uid_t missing;
    gss_name_t name = GSS_C_NO_NAME;
    gss_buffer_desc in;
    gss_buffer_desc out = GSS_C_EMPTY_BUFFER;
    uint32_t retmin, retmaj;
    int ret = 0;

    pw = getpwuid(uid);
    if (!pw) {
        /* e.g. CI containers running as a uid with no passwd entry */
        fprintf(stderr, "Test: test_uid_names skipped, own uid has no "
                        "passwd entry\n");
        return 0;
    }

    /* an existing uid must resolve to its user name */
    snprintf(struid, sizeof(struid), "%u", (unsigned)uid);
    in.value = struid;
    in.length = strlen(struid);
    retmaj = gssntlm_import_name(&retmin, &in, GSS_C_NT_STRING_UID_NAME,
                                 &name);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(STRING_UID) failed!",
                        retmaj, retmin);
        ret++;
    } else {
        retmaj = gssntlm_display_name(&retmin, name, &out, NULL);
        if (retmaj != GSS_S_COMPLETE ||
            strcmp(out.value, pw->pw_name) != 0) {
            fprintf(stderr, "uid %s: expected [%s]\n", struid, pw->pw_name);
            ret++;
        }
        gss_release_buffer(&retmin, &out);
        gssntlm_release_name(&retmin, &name);
    }

    in.value = &uid;
    in.length = sizeof(uid);
    retmaj = gssntlm_import_name(&retmin, &in, GSS_C_NT_MACHINE_UID_NAME,
                                 &name);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(MACHINE_UID) failed!",
                        retmaj, retmin);
        ret++;
    }
    gssntlm_release_name(&retmin, &name);

    /* a short buffer must be rejected, not read past its end */
    in.length = 1;
    retmaj = gssntlm_import_name(&retmin, &in, GSS_C_NT_MACHINE_UID_NAME,
                                 &name);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "MACHINE_UID with a 1 byte buffer should fail\n");
        ret++;
    }
    gssntlm_release_name(&retmin, &name);

    /* an unknown uid must fail cleanly */
    for (missing = 4000000000U; getpwuid(missing) != NULL; missing--) ;
    snprintf(struid, sizeof(struid), "%u", (unsigned)missing);
    in.value = struid;
    in.length = strlen(struid);
    retmaj = gssntlm_import_name(&retmin, &in, GSS_C_NT_STRING_UID_NAME,
                                 &name);
    if (retmaj == GSS_S_COMPLETE) {
        fprintf(stderr, "unknown uid %s should fail\n", struid);
        ret++;
    }
    gssntlm_release_name(&retmin, &name);

    return ret;
}

int test_debug(void)
{
    char *test_env;
    uint32_t maj, min;

    test_env = getenv("NTLMSSP_TEST_DEBUG");
    if (test_env) {
        fprintf(stderr, "%s\n", test_env);
        gss_buffer_desc val = { strlen(test_env), test_env };
        maj = gssntlm_mech_invoke(&min, discard_const(&gssntlm_oid),
                                  discard_const(&gssntlm_debug_oid), &val);
        if (maj != GSS_S_COMPLETE) {
            fprintf(stderr, "%d %d\n", maj, min);
            return 1;
        }
        return 0;
    }

    /* enable trace debugging by default in tests */
    setenv("GSSNTLMSSP_DEBUG", "tests-trace.log", 0);

    return 0;
}

int test_bad_challenge(struct ntlm_ctx *ctx)
{
    struct ntlm_buffer challenge = { T_ServerChallenge, 8 };
    struct ntlm_buffer message = { 0 };
    struct wire_chal_msg *msg;
    uint32_t type;
    uint32_t flags;
    char *target_name = NULL;
    uint8_t chal[8];
    struct ntlm_buffer rchallenge = { chal, 8 };
    int ret;

    /* check we can decode encode/decode NULL target_name */
    flags = T_NTLMv1.ChallengeFlags &
                ~(NTLMSSP_TARGET_TYPE_SERVER | NTLMSSP_TARGET_TYPE_DOMAIN);
    flags |= NTLMSSP_NEGOTIATE_UNICODE;

    ret = ntlm_encode_chal_msg(ctx, flags, NULL,
                               &challenge, NULL, &message);
    if (ret) return ret;

    /* Doctor the message to set back NTLMSSP_TARGET_TYPE_SERVER */
    msg = (struct wire_chal_msg *)message.data;
    msg->neg_flags |= NTLMSSP_TARGET_TYPE_SERVER;

    ret = ntlm_decode_msg_type(ctx, &message, &type);
    if (ret) return ret;
    if (type != 2) return EINVAL;

    ret = ntlm_decode_chal_msg(ctx, &message, &flags, &target_name,
                               &rchallenge, NULL);
    if (ret) return ret;

    if (target_name != NULL) {
        ret = EINVAL;
        free(target_name);
    }
    free(message.data);

    return ret;
}

/* A server must not be able to substitute the target name the client puts
 * in its authenticated target info by flagging its own as unverified */
int test_unverified_spn(struct ntlm_ctx *ctx)
{
    const char *spn = "HTTP/server.example.com";
    const char *other = "HTTP/other.example.com";
    uint32_t av_flags = MSVAVFLAGS_UNVERIFIED_SPN;
    struct ntlm_buffer in = { 0 };
    struct ntlm_buffer out = { 0 };
    struct ntlm_buffer cb = { 0 };
    char *target_name = NULL;
    uint64_t srv_time;
    uint32_t out_flags = 0;
    int ret;

    ret = ntlm_encode_target_info(ctx, discard_const("SERVER"), NULL,
                                  NULL, NULL, NULL, &av_flags, NULL,
                                  NULL, discard_const(other), NULL, &in);
    if (ret) return ret;

    ret = ntlm_process_target_info(ctx, false, &in, spn, &cb, &out,
                                   &srv_time, NULL);
    free(in.data);
    if (ret == 0) {
        fprintf(stderr, "Mismatched unverified SPN was accepted\n");
        free(out.data);
        return EINVAL;
    }

    /* a matching name is still accepted, without the server's flag */
    ret = ntlm_encode_target_info(ctx, discard_const("SERVER"), NULL,
                                  NULL, NULL, NULL, &av_flags, NULL,
                                  NULL, discard_const(spn), NULL, &in);
    if (ret) return ret;

    ret = ntlm_process_target_info(ctx, false, &in, spn, &cb, &out,
                                   &srv_time, NULL);
    free(in.data);
    if (ret) return ret;

    ret = ntlm_decode_target_info(ctx, &out, NULL, NULL, NULL, NULL, NULL,
                                  &target_name, &out_flags, NULL, NULL, NULL);
    free(out.data);
    if (ret) return ret;

    if (!target_name || strcmp(target_name, spn) != 0 ||
        (out_flags & MSVAVFLAGS_UNVERIFIED_SPN)) {
        ret = EINVAL;
    }
    free(target_name);
    return ret;
}

/* A server must not be able to make the client derive its session key from
 * the LM hash when LM is not allowed, the LM hash is never computed in that
 * case and the key would be all zeros */
int test_non_nt_session_key(struct ntlm_ctx *ctx)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc cli_token = { 0 };
    gss_buffer_desc srv_token = { 0 };
    const char *username = "TESTDOM\\testuser";
    const char *password = "testpassword";
    const char *srvname = "test@testserver";
    gss_name_t gss_username = NULL;
    gss_name_t gss_srvname = NULL;
    gss_buffer_desc nbuf;
    struct ntlm_buffer challenge = { T_ServerChallenge, 8 };
    struct ntlm_buffer message = { 0 };
    struct ntlm_key nt_hash = { .length = 16 };
    struct ntlm_key session_base_key = { .length = 16 };
    struct gssntlm_ctx *gctx;
    uint32_t retmin, retmaj;
    uint32_t flags;
    int ret;

    /* NTLMv1 with extended session security, no LM */
    setenv("LM_COMPAT_LEVEL", "2", 1);

    nbuf.value = discard_const(username);
    nbuf.length = strlen(username);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_USER_NAME,
                                 &gss_username);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(username) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* the user file has no LM hash when LM is not allowed */
    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    retmaj = gssntlm_acquire_cred_from(&retmin, NULL,
                                       (gss_name_t)gss_username,
                                       GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
                                       GSS_C_INITIATE, GSS_C_NO_CRED_STORE,
                                       &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_acquire_cred(username) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    nbuf.value = discard_const(srvname);
    nbuf.length = strlen(srvname);
    retmaj = gssntlm_import_name(&retmin, &nbuf,
                                 GSS_C_NT_HOSTBASED_SERVICE,
                                 &gss_srvname);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_import_name(srvname) failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      0, 0, GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) {
        print_gss_error("gssntlm_init_sec_context 1 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    /* the server drops extended session security and asks for the
     * LM based session key */
    flags = NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_NEGOTIATE_NTLM |
            NTLMSSP_NEGOTIATE_ALWAYS_SIGN | NTLMSSP_NEGOTIATE_128 |
            NTLMSSP_NEGOTIATE_56 | NTLMSSP_REQUEST_NON_NT_SESSION_KEY;
    ret = ntlm_encode_chal_msg(ctx, flags, NULL, &challenge, NULL, &message);
    if (ret) goto done;

    srv_token.value = message.data;
    srv_token.length = message.length;
    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx,
                                      gss_srvname, GSS_C_NO_OID,
                                      0, 0, GSS_C_NO_CHANNEL_BINDINGS,
                                      &srv_token, NULL, &cli_token,
                                      NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) {
        print_gss_error("gssntlm_init_sec_context 2 failed!",
                        retmaj, retmin);
        ret = EINVAL;
        goto done;
    }

    gctx = (struct gssntlm_ctx *)cli_ctx;

    /* without the LM key the key exchange key is the session base key */
    ret = NTOWFv1(password, &nt_hash);
    if (ret) goto done;
    ret = ntlm_session_base_key(&nt_hash, &session_base_key);
    if (ret) goto done;
    ret = test_keys("exported session key", &session_base_key,
                    &gctx->exported_session_key);
    if (ret) goto done;

    if (gctx->neg_flags & NTLMSSP_REQUEST_NON_NT_SESSION_KEY) {
        fprintf(stderr, "NTLMSSP_REQUEST_NON_NT_SESSION_KEY was accepted\n");
        ret = EINVAL;
        goto done;
    }

    ret = 0;

done:
    setenv("LM_COMPAT_LEVEL", "5", 1);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &gss_username);
    gssntlm_release_name(&retmin, &gss_srvname);
    gssntlm_release_cred(&retmin, &cli_cred);
    gss_release_buffer(&retmin, &cli_token);
    free(message.data);
    return ret;
}

/* Runs a whole exchange with extended session security removed from the
 * CHALLENGE message, and with strip_neg also from the NEGOTIATE message so that
 * the server does not use it either. Returns the status the client gives to a
 * message protected by the server, or GSS_S_CONTINUE_NEEDED if that step was
 * not reached. Without services there is no message to check, and the status of
 * the last accept call is returned. */
static uint32_t no_ext_sec_exchange(const char *level, uint32_t req,
                                    bool strip_neg, uint32_t *neg_flags)
{
    gss_ctx_id_t cli_ctx = GSS_C_NO_CONTEXT;
    gss_ctx_id_t srv_ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t cli_cred = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t srv_cred = GSS_C_NO_CREDENTIAL;
    gss_buffer_desc neg = { 0 };
    gss_buffer_desc chal = { 0 };
    gss_buffer_desc auth = { 0 };
    gss_buffer_desc token = { 0 };
    gss_buffer_desc out = { 0 };
    gss_name_t user = GSS_C_NO_NAME;
    gss_name_t srv = GSS_C_NO_NAME;
    gss_buffer_desc buf;
    const char *username;
    uint32_t retmaj, retmin;
    uint32_t result = GSS_S_CONTINUE_NEEDED;

    *neg_flags = 0;
    setenv("LM_COMPAT_LEVEL", level, 1);

    username = getenv("TEST_USER_NAME");
    if (username == NULL) {
        username = "TESTDOM\\testuser";
    }
    buf.value = discard_const(username);
    buf.length = strlen(buf.value);
    retmaj = gssntlm_import_name(&retmin, &buf, GSS_C_NT_USER_NAME, &user);
    if (retmaj != GSS_S_COMPLETE) goto done;

    buf.value = discard_const("test@testserver");
    buf.length = strlen(buf.value);
    retmaj = gssntlm_import_name(&retmin, &buf, GSS_C_NT_HOSTBASED_SERVICE,
                                 &srv);
    if (retmaj != GSS_S_COMPLETE) goto done;

    buf.value = discard_const("testpassword");
    buf.length = strlen(buf.value);
    retmaj = gssntlm_acquire_cred_with_password(&retmin, user, &buf,
                                                GSS_C_INDEFINITE,
                                                GSS_C_NO_OID_SET,
                                                GSS_C_INITIATE,
                                                &cli_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    retmaj = gssntlm_acquire_cred(&retmin, srv, GSS_C_INDEFINITE,
                                  GSS_C_NO_OID_SET, GSS_C_ACCEPT,
                                  &srv_cred, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx, srv,
                                      GSS_C_NO_OID, req, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS,
                                      GSS_C_NO_BUFFER, NULL, &neg,
                                      NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;

    if (strip_neg) {
        struct wire_neg_msg *msg = (struct wire_neg_msg *)neg.value;

        msg->neg_flags &=
            htole32(~NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY);
    }

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred, &neg,
                                        GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                        &chal, NULL, NULL, NULL);
    if (retmaj != GSS_S_CONTINUE_NEEDED) goto done;

    ((struct wire_chal_msg *)chal.value)->neg_flags &=
        htole32(~NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY);

    retmaj = gssntlm_init_sec_context(&retmin, cli_cred, &cli_ctx, srv,
                                      GSS_C_NO_OID, req, 0,
                                      GSS_C_NO_CHANNEL_BINDINGS, &chal, NULL,
                                      &auth, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;
    *neg_flags = ((struct gssntlm_ctx *)cli_ctx)->neg_flags;

    retmaj = gssntlm_accept_sec_context(&retmin, &srv_ctx, srv_cred, &auth,
                                        GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                        &out, NULL, NULL, NULL);
    if (retmaj != GSS_S_COMPLETE) goto done;

    buf.value = discard_const("test message");
    buf.length = strlen(buf.value);
    if (req & GSS_C_CONF_FLAG) {
        retmaj = gssntlm_wrap(&retmin, srv_ctx, 1, 0, &buf, NULL, &token);
        if (retmaj != GSS_S_COMPLETE) goto done;
        result = gssntlm_unwrap(&retmin, cli_ctx, &token, &out, NULL, NULL);
    } else if (req & GSS_C_INTEG_FLAG) {
        retmaj = gssntlm_get_mic(&retmin, srv_ctx, 0, &buf, &token);
        if (retmaj != GSS_S_COMPLETE) goto done;
        result = gssntlm_verify_mic(&retmin, cli_ctx, &buf, &token, NULL);
    } else {
        result = retmaj;
    }

done:
    gss_release_buffer(&retmin, &neg);
    gss_release_buffer(&retmin, &chal);
    gss_release_buffer(&retmin, &auth);
    gss_release_buffer(&retmin, &token);
    gss_release_buffer(&retmin, &out);
    gssntlm_delete_sec_context(&retmin, &cli_ctx, GSS_C_NO_BUFFER);
    gssntlm_delete_sec_context(&retmin, &srv_ctx, GSS_C_NO_BUFFER);
    gssntlm_release_name(&retmin, &user);
    gssntlm_release_name(&retmin, &srv);
    gssntlm_release_cred(&retmin, &cli_cred);
    gssntlm_release_cred(&retmin, &srv_cred);
    return result;
}

/* An NTLMv2 client must keep extended session security for signing and sealing
 * even if the CHALLENGE message lacks it */
int test_gssapi_no_ext_sec(void)
{
    static const struct {
        const char *level;
        uint32_t req;
        bool strip_neg;
        uint32_t status;
        bool ext_sec;
    } tests[] = {
        /* the server uses it, but does not announce it */
        { "3", GSS_C_INTEG_FLAG, false, GSS_S_COMPLETE, true },
        { "3", GSS_C_CONF_FLAG, false, GSS_S_COMPLETE, true },
        /* the server does not use it, its CRC32 checksum must be refused */
        { "3", GSS_C_INTEG_FLAG, true, GSS_S_BAD_SIG, true },
        { "3", GSS_C_CONF_FLAG, true, GSS_S_BAD_SIG, true },
        /* authentication only and NTLMv1 follow the server */
        { "3", 0, true, GSS_S_COMPLETE, false },
        { "2", GSS_C_INTEG_FLAG, true, GSS_S_COMPLETE, false },
    };
    char *old_lvl = NULL;
    uint32_t retmaj, neg_flags;
    int ret = 0;

    setenv("NTLM_USER_FILE", TEST_USER_FILE, 0);
    if (getenv("LM_COMPAT_LEVEL")) {
        old_lvl = strdup(getenv("LM_COMPAT_LEVEL"));
    }

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        bool ext_sec;

        retmaj = no_ext_sec_exchange(tests[i].level, tests[i].req,
                                     tests[i].strip_neg, &neg_flags);
        ext_sec = (neg_flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY);
        if (retmaj != tests[i].status || ext_sec != tests[i].ext_sec) {
            fprintf(stderr, "Case %zu: expected status %x and extended "
                            "session security %d, got %x and %d\n",
                    i, tests[i].status, tests[i].ext_sec, retmaj, ext_sec);
            ret = EINVAL;
        }
    }

    if (old_lvl) {
        setenv("LM_COMPAT_LEVEL", old_lvl, 1);
        free(old_lvl);
    } else {
        unsetenv("LM_COMPAT_LEVEL");
    }
    return ret;
}

int main(int argc, const char *argv[])
{
    struct ntlm_ctx *ctx;
    int gret = 0;
    int ret;

    fprintf(stderr, "Test setup debug\n");
    ret = test_debug();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test errors\n");
    ret = test_Errors();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    ret = ntlm_init_ctx(&ctx);
    if (ret) goto done;

    fprintf(stderr, "Test LMOWFv1\n");
    ret = test_LMOWFv1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test NTOWFv1\n");
    ret = test_NTOWFv1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test LMResponse v1\n");
    ret = test_LMResponseV1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test NTResponse v1\n");
    ret = test_NTResponseV1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test SessionBaseKey v1\n");
    ret = test_SessionBaseKeyV1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test LM KeyExchangeKey\n");
    ret = test_LM_KeyExchangeKey(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test EncryptedSessionKey v1 (1)\n");
    ret = test_EncryptedSessionKey1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test EncryptedSessionKey v1 (2)\n");
    ret = test_EncryptedSessionKey2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test EncryptedSessionKey v1 (3)\n");
    ret = test_EncryptedSessionKey3(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    /* override internal version for V1 test vector */
    ntlm_internal_set_version(6, 0, 6000, 15);

    fprintf(stderr, "Test decoding ChallengeMessage v1\n");
    ret = test_DecodeChallengeMessageV1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test encoding ChallengeMessage v1\n");
    ret = test_EncodeChallengeMessageV1(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test LMResponse v2\n");
    ret = test_LMResponseV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test NTResponse v2\n");
    ret = test_NTResponseV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test SessionBaseKey v2\n");
    ret = test_SessionBaseKeyV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test NTOWFv2 with over-long user name\n");
    ret = test_NTOWFv2_long(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test EncryptedSessionKey v2\n");
    ret = test_EncryptedSessionKey(ctx, &T_NTLMv2.SessionBaseKey,
                                   &T_NTLMv2.EncryptedSessionKey);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test short NTResponse v2\n");
    ret = test_ShortNTResponseV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    /* override internal version for V2 test vector */
    ntlm_internal_set_version(6, 0, 6000, 15);

    fprintf(stderr, "Test decoding ChallengeMessage v2\n");
    ret = test_DecodeChallengeMessageV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test encoding ChallengeMessage v2\n");
    ret = test_EncodeChallengeMessageV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test decoding AuthenticateMessage v2\n");
    ret = test_DecodeAuthenticateMessageV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test encoding AuthenticateMessage v2\n");
    ret = test_EncodeAuthenticateMessageV2(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    /* override internal version for CBT test vector */
    ntlm_internal_set_version(6, 1, 7600, 15);

    fprintf(stderr, "Test decoding ChallengeMessage v2 with CBT\n");
    ret = test_DecodeChallengeMessageV2CBT(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test encoding ChallengeMessage v2 with CBT\n");
    ret = test_EncodeChallengeMessageV2CBT(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test decoding AuthenticateMessage v2 with CBT\n");
    ret = test_DecodeAuthenticateMessageV2CBT(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test sealing a Message with No Extended Security\n");
    ret = test_GSS_Wrap_EX(ctx, &T_GSSWRAPv1noESS);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test sealing a Message with NTLMv1 Extended Security\n");
    ret = test_GSS_Wrap_EX(ctx, &T_GSSWRAPEXv1);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test sealing a Message with NTLMv2 Extended Security\n");
    ret = test_GSS_Wrap_EX(ctx, &T_GSSWRAPEXv2);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test resetting the RC4 state with no keys\n");
    ret = test_ResetRC4NoKey(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, " *** Test with NTLMv1 auth\n");
    setenv("LM_COMPAT_LEVEL", "0", 1);

    fprintf(stderr, "Test GSSAPI conversation (user env file)\n");
    ret = test_gssapi_1(true, false, false, false);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test GSSAPI conversation (cred store)\n");
    ret = test_gssapi_1(true, false, false, true);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test GSSAPI conversation (no SEAL)\n");
    ret = test_gssapi_1(true, false, true, false);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test GSSAPI conversation (with password)\n");
    ret = test_gssapi_1(false, false, false, false);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test Connectionless exchange\n");
    ret = test_gssapi_cl();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, " *** Again forcing NTLMv2 auth\n");
    setenv("LM_COMPAT_LEVEL", "5", 1);

    fprintf(stderr, "Test GSSAPI conversation (user env file)\n");
    ret = test_gssapi_1(true, false, false, false);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test GSSAPI conversation (no SEAL)\n");
    ret = test_gssapi_1(true, false, true, false);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test GSSAPI conversation (with password)\n");
    ret = test_gssapi_1(false, false, false, false);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test GSSAPI conversation (with CB)\n");
    ret = test_gssapi_1(false, true, false, false);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test Connectionless exchange\n");
    ret = test_gssapi_cl();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test RFC5801 SPI\n");
    ret = test_gssapi_rfc5801();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test RFC5587 SPI\n");
    ret = test_gssapi_rfc5587();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test RFC6680 SPI\n");
    ret = test_gssapi_rfc6680();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test ZERO LM_KEY\n");
    ret = test_ZERO_LMKEY(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test NTOWF with UTF16\n");
    ret = test_NTOWF_UTF16(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test LMOWFv1 upper-case buffer handling\n");
    ret = test_LMOWFv1_upcase(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test Bad Challenge Message\n");
    ret = test_bad_challenge(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test server set unverified SPN flag\n");
    ret = test_unverified_spn(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test Acquired cred from with no name\n");
    ret = test_ACQ_NO_NAME();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test Acquire cred with a counted password buffer\n");
    ret = test_ACQ_password_length();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test exporting and importing a user credential\n");
    ret = test_cred_export_import();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test disabled smbpasswd user is not used\n");
    ret = test_ACQ_disabled_user();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test importing different name forms\n");
    ret = test_import_name();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret += ret;

    fprintf(stderr, "Test importing different hostbased name forms\n");
    ret = test_hostbased_name();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret += ret;

    fprintf(stderr, "Test repeated string AV pair in target info\n");
    ret = test_dup_av_pair(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test displaying names with missing parts\n");
    ret = test_display_names();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret += ret;

    fprintf(stderr, "Test importing uid names\n");
    ret = test_uid_names();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret += ret;

    fprintf(stderr, "Test Negotiate flags variations\n");
    ret = test_gssapi_neg_flags();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test export of a context larger than the initial buffer\n");
    ret = test_export_large_context();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test placeholder LM hashes are not accepted\n");
    ret = test_placeholder_lm_hash();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test MIC with signing not negotiated\n");
    ret = test_dummy_signature();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test server requested non NT session key\n");
    ret = test_non_nt_session_key(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test challenge without extended session security\n");
    ret = test_gssapi_no_ext_sec();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test NTLMv1 rejected for local creds on domain server\n");
    ret = test_gssapi_domsrv_local_v1();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test LM key refused for local creds without LM on domain server\n");
    ret = test_gssapi_domsrv_local_lm_key();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test channel bindings refused without NTLMv2\n");
    ret = test_gssapi_cb_no_ntlmv2();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test tampered NTLMv2 blob with valid LMv2 rejected\n");
    ret = test_gssapi_lmv2_tampered_blob(ctx);
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test missing channel bindings rejected by acceptor\n");
    ret = test_gssapi_srv_cb_required();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test dummy MIC rejected with confidentiality only\n");
    ret = test_gssapi_conf_only_mic();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

    fprintf(stderr, "Test imported context without RC4 state is rejected\n");
    ret = test_gssapi_import_missing_seal_state();
    fprintf(stderr, "Test: %s\n", (ret ? "FAIL":"SUCCESS"));
    if (ret) gret++;

done:
    ntlm_free_ctx(&ctx);
    return gret;
}
