/*
 * Copyright (C) vvzhlw
 *
 * fTPM Benchmark TA - measures OP-TEE fTPM TA performance from TEE side.
 *
 * Constructs raw TPM2 command packets and sends them through direct
 * TA-to-TA invocation to the OP-TEE fTPM TA to benchmark TPM operations.
 *
 * Test items: RNG-64, PCR-Extend(SHA256), Seal, Load(ECC-256),
 *             ECDSA-256(Sign), AES-256-CFB(Enc)
 */

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <utee_syscalls.h>

#include <ftpm_bench_ta.h>

/* OP-TEE fTPM TA UUID: BC50D971-D4C9-42C4-82CB-343FB7F37896 */
#define TA_FTPM_UUID \
	{ 0xBC50D971, 0xD4C9, 0x42C4, \
		{ 0x82, 0xCB, 0x34, 0x3F, 0xB7, 0xF3, 0x78, 0x96 } }

#define TA_FTPM_SUBMIT_COMMAND	0

/* ---------- TPM2 command/response constants ---------- */

#define TPM2_HEADER_SIZE	10
#define TPM2_MAX_CMD_SIZE	4096
#define TPM2_MAX_RESP_SIZE	4096

/* Tags */
#define TPM2_ST_NO_SESSIONS	0x8001
#define TPM2_ST_SESSIONS	0x8002

/* Command codes */
#define TPM2_CC_Startup		0x00000144
#define TPM2_CC_GetRandom	0x0000017B
#define TPM2_CC_PCR_Extend	0x00000182
#define TPM2_CC_CreatePrimary	0x00000131
#define TPM2_CC_Create		0x00000153
#define TPM2_CC_Load		0x00000157
#define TPM2_CC_FlushContext	0x00000165
#define TPM2_CC_Sign		0x0000015D
#define TPM2_CC_EncryptDecrypt2	0x00000193

/* Response codes */
#define TPM2_RC_SUCCESS		0x00000000

/* Algorithm IDs */
#define TPM2_ALG_RSA		0x0001
#define TPM2_ALG_SHA256		0x000B
#define TPM2_ALG_AES		0x0006
#define TPM2_ALG_CFB		0x0043
#define TPM2_ALG_NULL		0x0010
#define TPM2_ALG_ECC		0x0023
#define TPM2_ALG_ECDSA		0x0018
#define TPM2_ALG_KEYEDHASH	0x0008
#define TPM2_ALG_SYMCIPHER	0x0025

/* ECC curves */
#define TPM2_ECC_NIST_P256	0x0003

/* Object attributes */
#define TPMA_OBJ_fixedTPM		(1U << 1)
#define TPMA_OBJ_fixedParent		(1U << 4)
#define TPMA_OBJ_sensitiveDataOrigin	(1U << 5)
#define TPMA_OBJ_userWithAuth		(1U << 6)
#define TPMA_OBJ_noDA			(1U << 10)
#define TPMA_OBJ_sign			(1U << 18)
#define TPMA_OBJ_decrypt		(1U << 17)
#define TPMA_OBJ_restricted		(1U << 16)

/* Hierarchy handles */
#define TPM2_RH_OWNER		0x40000001
#define TPM2_RS_PW		0x40000009

/* SHA256 digest size */
#define SHA256_DIGEST_SIZE	32

/* ---------- Benchmark configuration ---------- */
#define BENCH_DEFAULT_LOOP	1000

/* ---------- Direct console output (bypasses TRACE_LEVEL) ---------- */

static void bench_printf(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

static void bench_printf(const char *fmt, ...)
{
	char buf[256];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);

	if (n > 0)
		_utee_log(buf, (size_t)n);
}

/* ---------- Buffer helpers ---------- */

static uint8_t cmd_buf[TPM2_MAX_CMD_SIZE];
static uint8_t resp_buf[TPM2_MAX_RESP_SIZE];

static inline void put_u16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v);
}

static inline void put_u32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v);
}

static inline uint16_t get_u16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | p[1];
}

static inline uint32_t get_u32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void build_header(uint8_t *buf, uint16_t tag, uint32_t size,
			  uint32_t cc)
{
	put_u16(buf + 0, tag);
	put_u32(buf + 2, size);
	put_u32(buf + 6, cc);
}

static uint32_t get_resp_code(const uint8_t *resp)
{
	return get_u32(resp + 6);
}

/* Password auth area for a single handle with empty password */
static size_t append_pw_auth(uint8_t *buf, size_t off)
{
	size_t auth_start = off;

	/* authorizationSize placeholder (4 bytes) */
	off += 4;

	/* authHandle session: TPM_RS_PW */
	put_u32(buf + off, TPM2_RS_PW); off += 4;

	/* nonceCaller: empty TPM2B */
	put_u16(buf + off, 0); off += 2;

	/* sessionAttributes: continueSession */
	buf[off++] = 0x01;

	/* hmac: empty TPM2B */
	put_u16(buf + off, 0); off += 2;

	/* Fill in authorizationSize */
	put_u32(buf + auth_start, (uint32_t)(off - auth_start - 4));

	return off;
}

/* ---------- fTPM TA session ---------- */

static TEE_TASessionHandle ftpm_session = TEE_HANDLE_NULL;

static TEE_Result ftpm_open(void)
{
	TEE_UUID uuid = TA_FTPM_UUID;
	uint32_t origin = 0;

	if (ftpm_session != TEE_HANDLE_NULL)
		return TEE_SUCCESS;

	return TEE_OpenTASession(&uuid, TEE_TIMEOUT_INFINITE, 0, NULL,
				 &ftpm_session, &origin);
}

static void ftpm_close(void)
{
	if (ftpm_session != TEE_HANDLE_NULL) {
		TEE_CloseTASession(ftpm_session);
		ftpm_session = TEE_HANDLE_NULL;
	}
}

/* Submit a TPM command and get response via fTPM TA */
static TEE_Result tpm_submit(const uint8_t *cmd, size_t cmd_len,
			     uint8_t *resp, size_t *resp_len)
{
	TEE_Param params[4];
	uint32_t origin = 0;
	TEE_Result res;

	memset(params, 0, sizeof(params));
	params[0].memref.buffer = (void *)cmd;
	params[0].memref.size = cmd_len;
	params[1].memref.buffer = resp;
	params[1].memref.size = *resp_len;

	res = TEE_InvokeTACommand(ftpm_session, TEE_TIMEOUT_INFINITE,
				  TA_FTPM_SUBMIT_COMMAND,
				  TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
						  TEE_PARAM_TYPE_MEMREF_INOUT,
						  TEE_PARAM_TYPE_NONE,
						  TEE_PARAM_TYPE_NONE),
				  params, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("tpm_submit failed: res=0x%08x origin=%u cmd_len=%zu",
		     res, origin, cmd_len);
		return res;
	}

	*resp_len = params[1].memref.size;

	/* Check TPM response code */
	if (*resp_len >= 10) {
		uint32_t rc = get_u32(resp + 6);

		if (rc != 0) {
			EMSG("TPM error: rc=0x%08x cmd_len=%zu resp_len=%zu",
			     rc, cmd_len, *resp_len);
		}
	}

	return TEE_SUCCESS;
}

/* ---------- High-precision timer using rdtime ---------- */

/* OP-TEE on RISC-V: rdtime gives cycle count at CFG_RISCV_MTIME_RATE (10MHz) */
static inline uint64_t rdtime(void)
{
	uint64_t val;

	asm volatile("rdtime %0" : "=r"(val));
	return val;
}

/* Convert timer ticks to microseconds (assume 10MHz mtime rate) */
#define TICKS_PER_US	10

static inline uint64_t ticks_to_us(uint64_t ticks)
{
	return ticks / TICKS_PER_US;
}

/* ---------- Statistics ---------- */

struct bench_stats {
	uint64_t min;
	uint64_t max;
	uint64_t sum;
	uint32_t count;
	uint64_t total_start;
	uint64_t total_end;
};

static void stats_init(struct bench_stats *s)
{
	memset(s, 0, sizeof(*s));
	s->min = UINT64_MAX;
}

static void stats_record(struct bench_stats *s, uint64_t start, uint64_t end)
{
	uint64_t elapsed = end - start;

	if (elapsed < s->min)
		s->min = elapsed;
	if (elapsed > s->max)
		s->max = elapsed;
	s->sum += elapsed;
	s->count++;
}

static void stats_print(const char *name, struct bench_stats *s, int raw_mode)
{
	uint64_t min_us, max_us, avg_sum_us, avg_total_us, total_us;

	if (s->count == 0) {
		bench_printf("%-20s No data\n", name);
		return;
	}

	min_us = ticks_to_us(s->min);
	max_us = ticks_to_us(s->max);
	avg_sum_us = ticks_to_us(s->sum / s->count);
	total_us = ticks_to_us(s->total_end - s->total_start);
	avg_total_us = total_us / s->count;

	if (raw_mode)
		return;

	bench_printf("%-20s %6" PRIu32 " ops | min: %10" PRIu64 " us | "
		   "max: %10" PRIu64 " us | avg(sum): %10" PRIu64 " us | "
		   "avg(total): %10" PRIu64 " us | total: %10" PRIu64 " ms\n",
		   name, s->count, min_us, max_us, avg_sum_us, avg_total_us,
		   total_us / 1000);
}

/* ---------- TPM2 FlushContext helper ---------- */

static TEE_Result tpm_flush(uint32_t handle)
{
	size_t off = TPM2_HEADER_SIZE;
	size_t rlen = TPM2_MAX_RESP_SIZE;

	put_u32(cmd_buf + off, handle);
	off += 4;

	build_header(cmd_buf, TPM2_ST_NO_SESSIONS, off, TPM2_CC_FlushContext);
	return tpm_submit(cmd_buf, off, resp_buf, &rlen);
}

/* ---------- TPM2_CreatePrimary: RSA-2048 SRK ---------- */

static TEE_Result tpm_create_primary_rsa(uint32_t *out_handle)
{
	size_t off = TPM2_HEADER_SIZE;
	size_t rlen = TPM2_MAX_RESP_SIZE;
	TEE_Result res;

	/* primaryHandle: TPM_RH_OWNER */
	put_u32(cmd_buf + off, TPM2_RH_OWNER);
	off += 4;

	/* Authorization area */
	off = append_pw_auth(cmd_buf, off);

	/* inSensitive: TPM2B_SENSITIVE_CREATE */
	{
		size_t sens_start = off;

		off += 2; /* size placeholder */
		/* sensitiveCreate.userAuth: empty */
		put_u16(cmd_buf + off, 0);
		off += 2;
		/* sensitiveCreate.data: empty */
		put_u16(cmd_buf + off, 0);
		off += 2;
		put_u16(cmd_buf + sens_start, (uint16_t)(off - sens_start - 2));
	}

	/* inPublic: TPM2B_PUBLIC */
	{
		size_t pub_start = off;

		off += 2; /* size placeholder */

		/* TPMT_PUBLIC */
		/* type: RSA */
		put_u16(cmd_buf + off, TPM2_ALG_RSA);
		off += 2;
		/* nameAlg: SHA256 */
		put_u16(cmd_buf + off, TPM2_ALG_SHA256);
		off += 2;
		/* objectAttributes */
		put_u32(cmd_buf + off,
			TPMA_OBJ_fixedTPM | TPMA_OBJ_fixedParent |
			TPMA_OBJ_sensitiveDataOrigin | TPMA_OBJ_userWithAuth |
			TPMA_OBJ_restricted | TPMA_OBJ_decrypt | TPMA_OBJ_noDA);
		off += 4;
		/* authPolicy: empty */
		put_u16(cmd_buf + off, 0);
		off += 2;

		/* TPMU_PUBLIC_PARMS: rsaDetail */
		/* symmetric: AES-128-CFB */
		put_u16(cmd_buf + off, TPM2_ALG_AES);
		off += 2;
		put_u16(cmd_buf + off, 128);
		off += 2;
		put_u16(cmd_buf + off, TPM2_ALG_CFB);
		off += 2;
		/* scheme: NULL */
		put_u16(cmd_buf + off, TPM2_ALG_NULL);
		off += 2;
		/* keyBits: 2048 */
		put_u16(cmd_buf + off, 2048);
		off += 2;
		/* exponent: 0 (default) */
		put_u32(cmd_buf + off, 0);
		off += 4;

		/* unique: TPM2B_PUBLIC_KEY_RSA (empty) */
		put_u16(cmd_buf + off, 0);
		off += 2;

		put_u16(cmd_buf + pub_start, (uint16_t)(off - pub_start - 2));
	}

	/* outsideInfo: empty */
	put_u16(cmd_buf + off, 0);
	off += 2;

	/* creationPCR: count=0 */
	put_u32(cmd_buf + off, 0);
	off += 4;

	build_header(cmd_buf, TPM2_ST_SESSIONS, off, TPM2_CC_CreatePrimary);

	res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
	if (res != TEE_SUCCESS)
		return res;

	if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
		EMSG("CreatePrimary(RSA) failed: 0x%08x",
		     get_resp_code(resp_buf));
		return TEE_ERROR_GENERIC;
	}

	/* Response: tag(2) + size(4) + rc(4) + handle(4) */
	*out_handle = get_u32(resp_buf + TPM2_HEADER_SIZE);
	return TEE_SUCCESS;
}

/* ---------- Test 1: RNG-64 ---------- */

static TEE_Result bench_rng(int loop, int raw_mode)
{
	struct bench_stats stats;
	int i;
	TEE_Result res;

	stats_init(&stats);
	IMSG("--- RNG-64 ---");

	stats.total_start = rdtime();
	for (i = 0; i < loop; i++) {
		size_t off = TPM2_HEADER_SIZE;
		size_t rlen = TPM2_MAX_RESP_SIZE;
		uint64_t t0, t1;

		/* TPM2_GetRandom: bytesRequested = 64 */
		put_u16(cmd_buf + off, 64);
		off += 2;
		build_header(cmd_buf, TPM2_ST_NO_SESSIONS, off,
			     TPM2_CC_GetRandom);

		t0 = rdtime();
		res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
		t1 = rdtime();

		if (res != TEE_SUCCESS)
			return res;
		if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
			EMSG("GetRandom failed: 0x%08x",
			     get_resp_code(resp_buf));
			return TEE_ERROR_GENERIC;
		}

		if (raw_mode)
			bench_printf("RNG-64,%d,%" PRIu64 ",us\n", i + 1,
				   ticks_to_us(t1 - t0));

		stats_record(&stats, t0, t1);
	}
	stats.total_end = rdtime();

	stats_print("RNG-64", &stats, raw_mode);
	return TEE_SUCCESS;
}

/* ---------- Test 2: PCR-Extend(SHA-256) ---------- */

static TEE_Result bench_pcr_extend(int loop, int raw_mode)
{
	struct bench_stats stats;
	int i;
	TEE_Result res;
	uint8_t digest[SHA256_DIGEST_SIZE];

	memset(digest, 0x44, sizeof(digest));
	stats_init(&stats);
	IMSG("--- PCR-Extend(SHA-256) ---");

	stats.total_start = rdtime();
	for (i = 0; i < loop; i++) {
		size_t off = TPM2_HEADER_SIZE;
		size_t rlen = TPM2_MAX_RESP_SIZE;
		uint64_t t0, t1;

		/* pcrHandle: 16 */
		put_u32(cmd_buf + off, 16);
		off += 4;

		/* Authorization area */
		off = append_pw_auth(cmd_buf, off);

		/* digests: TPML_DIGEST_VALUES */
		/* count = 1 */
		put_u32(cmd_buf + off, 1);
		off += 4;
		/* TPMT_HA: hashAlg = SHA256 */
		put_u16(cmd_buf + off, TPM2_ALG_SHA256);
		off += 2;
		/* digest value (32 bytes, no size prefix) */
		memcpy(cmd_buf + off, digest, SHA256_DIGEST_SIZE);
		off += SHA256_DIGEST_SIZE;

		build_header(cmd_buf, TPM2_ST_SESSIONS, off,
			     TPM2_CC_PCR_Extend);

		t0 = rdtime();
		res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
		t1 = rdtime();

		if (res != TEE_SUCCESS)
			return res;
		if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
			EMSG("PCR_Extend failed: 0x%08x",
			     get_resp_code(resp_buf));
			return TEE_ERROR_GENERIC;
		}

		if (raw_mode)
			bench_printf("PCR-Extend,%d,%" PRIu64 ",us\n", i + 1,
				   ticks_to_us(t1 - t0));

		stats_record(&stats, t0, t1);
	}
	stats.total_end = rdtime();

	stats_print("PCR-Extend", &stats, raw_mode);
	return TEE_SUCCESS;
}

/* ---------- Test 3: Seal ---------- */

static TEE_Result bench_seal(uint32_t srk_handle, int loop, int raw_mode)
{
	struct bench_stats stats;
	int i;
	TEE_Result res;
	uint8_t seal_data[SHA256_DIGEST_SIZE];

	memset(seal_data, 0x33, sizeof(seal_data));
	stats_init(&stats);
	IMSG("--- Seal ---");

	stats.total_start = rdtime();
	for (i = 0; i < loop; i++) {
		size_t off = TPM2_HEADER_SIZE;
		size_t rlen = TPM2_MAX_RESP_SIZE;
		uint64_t t0, t1;

		/* parentHandle */
		put_u32(cmd_buf + off, srk_handle);
		off += 4;

		/* Authorization area */
		off = append_pw_auth(cmd_buf, off);

		/* inSensitive: TPM2B_SENSITIVE_CREATE */
		{
			size_t sens_start = off;

			off += 2;
			/* userAuth: empty */
			put_u16(cmd_buf + off, 0);
			off += 2;
			/* data: sealed data */
			put_u16(cmd_buf + off, sizeof(seal_data));
			off += 2;
			memcpy(cmd_buf + off, seal_data, sizeof(seal_data));
			off += sizeof(seal_data);
			put_u16(cmd_buf + sens_start,
				(uint16_t)(off - sens_start - 2));
		}

		/* inPublic: TPM2B_PUBLIC (KEYEDHASH for sealed data) */
		{
			size_t pub_start = off;

			off += 2;
			/* type: KEYEDHASH */
			put_u16(cmd_buf + off, TPM2_ALG_KEYEDHASH);
			off += 2;
			/* nameAlg: SHA256 */
			put_u16(cmd_buf + off, TPM2_ALG_SHA256);
			off += 2;
			/* objectAttributes: fixedTPM|fixedParent|userWithAuth|noDA */
			put_u32(cmd_buf + off,
				TPMA_OBJ_fixedTPM | TPMA_OBJ_fixedParent |
				TPMA_OBJ_userWithAuth | TPMA_OBJ_noDA);
			off += 4;
			/* authPolicy: empty */
			put_u16(cmd_buf + off, 0);
			off += 2;
			/* parameters: keyedHashDetail.scheme = NULL */
			put_u16(cmd_buf + off, TPM2_ALG_NULL);
			off += 2;
			/* unique: empty TPM2B_DIGEST */
			put_u16(cmd_buf + off, 0);
			off += 2;

			put_u16(cmd_buf + pub_start,
				(uint16_t)(off - pub_start - 2));
		}

		/* outsideInfo: empty */
		put_u16(cmd_buf + off, 0);
		off += 2;

		/* creationPCR: count=0 */
		put_u32(cmd_buf + off, 0);
		off += 4;

		build_header(cmd_buf, TPM2_ST_SESSIONS, off, TPM2_CC_Create);

		t0 = rdtime();
		res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
		t1 = rdtime();

		if (res != TEE_SUCCESS)
			return res;
		if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
			EMSG("Seal(Create) failed: 0x%08x",
			     get_resp_code(resp_buf));
			return TEE_ERROR_GENERIC;
		}

		if (raw_mode)
			bench_printf("Seal,%d,%" PRIu64 ",us\n", i + 1,
				   ticks_to_us(t1 - t0));

		stats_record(&stats, t0, t1);
	}
	stats.total_end = rdtime();

	stats_print("Seal", &stats, raw_mode);
	return TEE_SUCCESS;
}

/* ---------- Test 4: ECC-256 KeyGen + Load ---------- */

static TEE_Result bench_load_ecc(uint32_t srk_handle, int loop, int raw_mode,
				 uint8_t *key_priv, size_t *key_priv_len,
				 uint8_t *key_pub, size_t *key_pub_len,
				 uint32_t *loaded_handle)
{
	struct bench_stats stats;
	int i;
	TEE_Result res;
	size_t off, rlen;

	/* --- Step 1: Create ECC-256 key blob --- */
	off = TPM2_HEADER_SIZE;

	/* parentHandle */
	put_u32(cmd_buf + off, srk_handle);
	off += 4;

	/* Authorization area */
	off = append_pw_auth(cmd_buf, off);

	/* inSensitive: empty */
	{
		size_t sens_start = off;

		off += 2;
		put_u16(cmd_buf + off, 0);
		off += 2; /* userAuth */
		put_u16(cmd_buf + off, 0);
		off += 2; /* data */
		put_u16(cmd_buf + sens_start,
			(uint16_t)(off - sens_start - 2));
	}

	/* inPublic: ECC P-256 sign key */
	{
		size_t pub_start = off;

		off += 2;
		/* type: ECC */
		put_u16(cmd_buf + off, TPM2_ALG_ECC);
		off += 2;
		/* nameAlg: SHA256 */
		put_u16(cmd_buf + off, TPM2_ALG_SHA256);
		off += 2;
		/* objectAttributes */
		put_u32(cmd_buf + off,
			TPMA_OBJ_sensitiveDataOrigin | TPMA_OBJ_userWithAuth |
			TPMA_OBJ_sign | TPMA_OBJ_noDA);
		off += 4;
		/* authPolicy: empty */
		put_u16(cmd_buf + off, 0);
		off += 2;
		/* TPMS_ECC_PARMS */
		/* symmetric: NULL */
		put_u16(cmd_buf + off, TPM2_ALG_NULL);
		off += 2;
		/* scheme: ECDSA + SHA256 */
		put_u16(cmd_buf + off, TPM2_ALG_ECDSA);
		off += 2;
		put_u16(cmd_buf + off, TPM2_ALG_SHA256);
		off += 2;
		/* curveID: NIST P-256 */
		put_u16(cmd_buf + off, TPM2_ECC_NIST_P256);
		off += 2;
		/* kdf: NULL */
		put_u16(cmd_buf + off, TPM2_ALG_NULL);
		off += 2;

		/* unique: TPMS_ECC_POINT (x=empty, y=empty) */
		put_u16(cmd_buf + off, 0);
		off += 2; /* x size */
		put_u16(cmd_buf + off, 0);
		off += 2; /* y size */

		put_u16(cmd_buf + pub_start,
			(uint16_t)(off - pub_start - 2));
	}

	/* outsideInfo: empty */
	put_u16(cmd_buf + off, 0);
	off += 2;

	/* creationPCR: count=0 */
	put_u32(cmd_buf + off, 0);
	off += 4;

	build_header(cmd_buf, TPM2_ST_SESSIONS, off, TPM2_CC_Create);
	rlen = TPM2_MAX_RESP_SIZE;
	res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
	if (res != TEE_SUCCESS)
		return res;

	if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
		EMSG("Create(ECC) failed: 0x%08x", get_resp_code(resp_buf));
		return TEE_ERROR_GENERIC;
	}

	/* Parse response to extract outPrivate and outPublic */
	{
		size_t roff = TPM2_HEADER_SIZE;
		uint32_t param_size;
		uint16_t priv_size, pub_size;

		/* parameterSize (session response) */
		param_size = get_u32(resp_buf + roff);
		roff += 4;

		/* TPM2B_PRIVATE: size(2) + data */
		priv_size = get_u16(resp_buf + roff);
		if (priv_size + 2 > 512) {
			EMSG("Private blob too large: %u", priv_size);
			return TEE_ERROR_GENERIC;
		}
		memcpy(key_priv, resp_buf + roff, priv_size + 2);
		*key_priv_len = priv_size + 2;
		roff += priv_size + 2;

		/* TPM2B_PUBLIC: size(2) + data */
		pub_size = get_u16(resp_buf + roff);
		if (pub_size + 2 > 512) {
			EMSG("Public blob too large: %u", pub_size);
			return TEE_ERROR_GENERIC;
		}
		memcpy(key_pub, resp_buf + roff, pub_size + 2);
		*key_pub_len = pub_size + 2;

		(void)param_size;
	}

	IMSG("ECC-256 key created, priv_len=%zu pub_len=%zu",
	     *key_priv_len, *key_pub_len);

	/* --- Step 2: Benchmark Load --- */
	stats_init(&stats);
	IMSG("--- Load(ECC-256) ---");

	*loaded_handle = 0;

	stats.total_start = rdtime();
	for (i = 0; i < loop; i++) {
		uint64_t t0, t1;
		uint32_t handle;

		off = TPM2_HEADER_SIZE;

		/* parentHandle */
		put_u32(cmd_buf + off, srk_handle);
		off += 4;

		/* Authorization area */
		off = append_pw_auth(cmd_buf, off);

		/* inPrivate: TPM2B_PRIVATE */
		memcpy(cmd_buf + off, key_priv, *key_priv_len);
		off += *key_priv_len;

		/* inPublic: TPM2B_PUBLIC */
		memcpy(cmd_buf + off, key_pub, *key_pub_len);
		off += *key_pub_len;

		build_header(cmd_buf, TPM2_ST_SESSIONS, off, TPM2_CC_Load);

		rlen = TPM2_MAX_RESP_SIZE;
		t0 = rdtime();
		res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
		t1 = rdtime();

		if (res != TEE_SUCCESS)
			return res;
		if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
			EMSG("Load(ECC) failed: 0x%08x",
			     get_resp_code(resp_buf));
			return TEE_ERROR_GENERIC;
		}

		handle = get_u32(resp_buf + TPM2_HEADER_SIZE);

		/* Keep the last loaded handle for sign test */
		if (i == loop - 1)
			*loaded_handle = handle;
		else
			tpm_flush(handle);

		if (raw_mode)
			bench_printf("Load(ECC-256),%d,%" PRIu64 ",us\n", i + 1,
				   ticks_to_us(t1 - t0));

		stats_record(&stats, t0, t1);
	}
	stats.total_end = rdtime();

	stats_print("Load(ECC-256)", &stats, raw_mode);
	return TEE_SUCCESS;
}

/* ---------- Test 5: ECDSA-256 Sign ---------- */

static TEE_Result bench_ecdsa_sign(uint32_t key_handle, int loop, int raw_mode)
{
	struct bench_stats stats;
	int i;
	TEE_Result res;
	uint8_t digest[SHA256_DIGEST_SIZE];

	memset(digest, 0x22, sizeof(digest));
	stats_init(&stats);
	IMSG("--- ECDSA-256(Sign) ---");

	stats.total_start = rdtime();
	for (i = 0; i < loop; i++) {
		size_t off = TPM2_HEADER_SIZE;
		size_t rlen = TPM2_MAX_RESP_SIZE;
		uint64_t t0, t1;

		/* keyHandle */
		put_u32(cmd_buf + off, key_handle);
		off += 4;

		/* Authorization area */
		off = append_pw_auth(cmd_buf, off);

		/* digest: TPM2B_DIGEST */
		put_u16(cmd_buf + off, SHA256_DIGEST_SIZE);
		off += 2;
		memcpy(cmd_buf + off, digest, SHA256_DIGEST_SIZE);
		off += SHA256_DIGEST_SIZE;

		/* inScheme: TPMT_SIG_SCHEME = ECDSA + SHA256 */
		put_u16(cmd_buf + off, TPM2_ALG_ECDSA);
		off += 2;
		put_u16(cmd_buf + off, TPM2_ALG_SHA256);
		off += 2;

		/* validation: TPMT_TK_HASHCHECK */
		put_u16(cmd_buf + off, 0x8024);
		off += 2; /* tag: TPM_ST_HASHCHECK */
		put_u32(cmd_buf + off, TPM2_RH_OWNER);
		off += 4; /* hierarchy */
		put_u16(cmd_buf + off, 0);
		off += 2; /* digest: empty */

		build_header(cmd_buf, TPM2_ST_SESSIONS, off, TPM2_CC_Sign);

		t0 = rdtime();
		res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
		t1 = rdtime();

		if (res != TEE_SUCCESS)
			return res;
		if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
			EMSG("Sign(ECDSA) failed: 0x%08x",
			     get_resp_code(resp_buf));
			return TEE_ERROR_GENERIC;
		}

		if (raw_mode)
			bench_printf("ECDSA-256(Sign),%d,%" PRIu64 ",us\n", i + 1,
				   ticks_to_us(t1 - t0));

		stats_record(&stats, t0, t1);
	}
	stats.total_end = rdtime();

	stats_print("ECDSA-256(Sign)", &stats, raw_mode);
	return TEE_SUCCESS;
}

/* ---------- Test 6: AES-256-CFB Enc ---------- */

static TEE_Result bench_aes_enc(uint32_t srk_handle, int loop, int raw_mode)
{
	struct bench_stats stats;
	int i;
	TEE_Result res;
	size_t off, rlen;
	uint32_t aes_handle = 0;

	/* --- Create AES-256 symmetric key --- */
	off = TPM2_HEADER_SIZE;

	/* parentHandle */
	put_u32(cmd_buf + off, srk_handle);
	off += 4;

	/* Authorization area */
	off = append_pw_auth(cmd_buf, off);

	/* inSensitive: empty */
	{
		size_t sens_start = off;

		off += 2;
		put_u16(cmd_buf + off, 0);
		off += 2;
		put_u16(cmd_buf + off, 0);
		off += 2;
		put_u16(cmd_buf + sens_start,
			(uint16_t)(off - sens_start - 2));
	}

	/* inPublic: AES-256-CFB symmetric key */
	{
		size_t pub_start = off;

		off += 2;
		/* type: SYMCIPHER */
		put_u16(cmd_buf + off, TPM2_ALG_SYMCIPHER);
		off += 2;
		/* nameAlg: SHA256 */
		put_u16(cmd_buf + off, TPM2_ALG_SHA256);
		off += 2;
		/* objectAttributes */
		put_u32(cmd_buf + off,
			TPMA_OBJ_sensitiveDataOrigin | TPMA_OBJ_userWithAuth |
			TPMA_OBJ_sign | TPMA_OBJ_decrypt | TPMA_OBJ_noDA);
		off += 4;
		/* authPolicy: empty */
		put_u16(cmd_buf + off, 0);
		off += 2;
		/* TPMS_SYMCIPHER_PARMS: sym */
		/* algorithm: AES */
		put_u16(cmd_buf + off, TPM2_ALG_AES);
		off += 2;
		/* keyBits: 256 */
		put_u16(cmd_buf + off, 256);
		off += 2;
		/* mode: CFB */
		put_u16(cmd_buf + off, TPM2_ALG_CFB);
		off += 2;

		/* unique: TPM2B_DIGEST (empty) */
		put_u16(cmd_buf + off, 0);
		off += 2;

		put_u16(cmd_buf + pub_start,
			(uint16_t)(off - pub_start - 2));
	}

	/* outsideInfo: empty */
	put_u16(cmd_buf + off, 0);
	off += 2;

	/* creationPCR: count=0 */
	put_u32(cmd_buf + off, 0);
	off += 4;

	build_header(cmd_buf, TPM2_ST_SESSIONS, off, TPM2_CC_Create);
	rlen = TPM2_MAX_RESP_SIZE;
	res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
	if (res != TEE_SUCCESS)
		return res;

	if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
		EMSG("Create(AES) failed: 0x%08x", get_resp_code(resp_buf));
		return TEE_ERROR_GENERIC;
	}

	/* Parse outPrivate + outPublic, then Load the key */
	{
		uint8_t aes_priv[256], aes_pub[256];
		size_t aes_priv_len, aes_pub_len;
		size_t roff = TPM2_HEADER_SIZE;
		uint32_t param_size;
		uint16_t priv_size, pub_size;

		param_size = get_u32(resp_buf + roff);
		roff += 4;
		(void)param_size;

		priv_size = get_u16(resp_buf + roff);
		aes_priv_len = priv_size + 2;
		memcpy(aes_priv, resp_buf + roff, aes_priv_len);
		roff += aes_priv_len;

		pub_size = get_u16(resp_buf + roff);
		aes_pub_len = pub_size + 2;
		memcpy(aes_pub, resp_buf + roff, aes_pub_len);

		/* Load the AES key */
		off = TPM2_HEADER_SIZE;
		put_u32(cmd_buf + off, srk_handle);
		off += 4;
		off = append_pw_auth(cmd_buf, off);
		memcpy(cmd_buf + off, aes_priv, aes_priv_len);
		off += aes_priv_len;
		memcpy(cmd_buf + off, aes_pub, aes_pub_len);
		off += aes_pub_len;

		build_header(cmd_buf, TPM2_ST_SESSIONS, off, TPM2_CC_Load);
		rlen = TPM2_MAX_RESP_SIZE;
		res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
		if (res != TEE_SUCCESS)
			return res;

		if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
			EMSG("Load(AES) failed: 0x%08x",
			     get_resp_code(resp_buf));
			return TEE_ERROR_GENERIC;
		}

		aes_handle = get_u32(resp_buf + TPM2_HEADER_SIZE);
	}

	IMSG("AES-256 key loaded, handle=0x%08x", aes_handle);

	/* --- Benchmark EncryptDecrypt2 --- */
	stats_init(&stats);
	IMSG("--- AES-256-CFB(Enc) ---");

	{
		uint8_t plaintext[256];
		uint16_t data_len = 256;

		memset(plaintext, 0x5a, data_len);

		stats.total_start = rdtime();
		for (i = 0; i < loop; i++) {
			uint64_t t0, t1;

			off = TPM2_HEADER_SIZE;

			/* keyHandle */
			put_u32(cmd_buf + off, aes_handle);
			off += 4;

			/* Authorization area */
			off = append_pw_auth(cmd_buf, off);

			/* inData: TPM2B_MAX_BUFFER */
			put_u16(cmd_buf + off, data_len);
			off += 2;
			memcpy(cmd_buf + off, plaintext, data_len);
			off += data_len;

			/* decrypt: NO (encrypt mode) */
			cmd_buf[off++] = 0;

			/* mode: CFB */
			put_u16(cmd_buf + off, TPM2_ALG_CFB);
			off += 2;

			/* ivIn: TPM2B_IV (16 bytes zero for AES) */
			put_u16(cmd_buf + off, 16);
			off += 2;
			memset(cmd_buf + off, 0, 16);
			off += 16;

			build_header(cmd_buf, TPM2_ST_SESSIONS, off,
				     TPM2_CC_EncryptDecrypt2);

			rlen = TPM2_MAX_RESP_SIZE;
			t0 = rdtime();
			res = tpm_submit(cmd_buf, off, resp_buf, &rlen);
			t1 = rdtime();

			if (res != TEE_SUCCESS) {
				tpm_flush(aes_handle);
				return res;
			}
			if (get_resp_code(resp_buf) != TPM2_RC_SUCCESS) {
				EMSG("EncryptDecrypt2 failed: 0x%08x",
				     get_resp_code(resp_buf));
				tpm_flush(aes_handle);
				return TEE_ERROR_GENERIC;
			}

			if (raw_mode)
				bench_printf("AES-256-CFB(Enc),%d,%" PRIu64 ",us\n",
					   i + 1, ticks_to_us(t1 - t0));

			stats_record(&stats, t0, t1);
		}
		stats.total_end = rdtime();
	}

	stats_print("AES-256-CFB(Enc)", &stats, raw_mode);

	tpm_flush(aes_handle);
	return TEE_SUCCESS;
}

/* ---------- Main benchmark entry ---------- */

static TEE_Result run_all_benchmarks(int loop, int raw_mode)
{
	TEE_Result res;
	uint32_t srk_handle = 0;
	uint32_t ecc_handle = 0;
	uint8_t key_priv[512], key_pub[512];
	size_t key_priv_len = 0, key_pub_len = 0;

	res = ftpm_open();
	if (res != TEE_SUCCESS) {
		EMSG("Failed to open fTPM TA session: 0x%08x", res);
		return res;
	}

	bench_printf("=== fTPM TA TEE Benchmark ===\n");
	bench_printf("Iterations: %d, Output: %s\n", loop,
		   raw_mode ? "raw CSV" : "summary");

	/* Create SRK (needed for Seal, Load, AES key operations) */
	IMSG("Creating SRK...");
	res = tpm_create_primary_rsa(&srk_handle);
	if (res != TEE_SUCCESS) {
		EMSG("SRK creation failed: 0x%08x", res);
		goto out;
	}
	IMSG("SRK created, handle=0x%08x", srk_handle);

	/* Test 1: RNG-64 */
	res = bench_rng(loop, raw_mode);
	if (res != TEE_SUCCESS) {
		EMSG("bench_rng failed: 0x%08x", res);
		goto out;
	}

	/* Test 2: PCR-Extend(SHA-256) */
	res = bench_pcr_extend(loop, raw_mode);
	if (res != TEE_SUCCESS) {
		EMSG("bench_pcr_extend failed: 0x%08x", res);
		goto out;
	}

	/* Test 3: Seal */
	res = bench_seal(srk_handle, loop, raw_mode);
	if (res != TEE_SUCCESS) {
		EMSG("bench_seal failed: 0x%08x", res);
		goto out;
	}

	/* Test 4: Load(ECC-256) - also creates the key for sign test */
	res = bench_load_ecc(srk_handle, loop, raw_mode,
			     key_priv, &key_priv_len,
			     key_pub, &key_pub_len,
			     &ecc_handle);
	if (res != TEE_SUCCESS) {
		EMSG("bench_load_ecc failed: 0x%08x", res);
		goto out;
	}

	/* Test 5: ECDSA-256(Sign) - uses the loaded ECC key */
	if (ecc_handle != 0) {
		res = bench_ecdsa_sign(ecc_handle, loop, raw_mode);
		if (res != TEE_SUCCESS) {
			EMSG("bench_ecdsa_sign failed: 0x%08x", res);
			goto out;
		}
	}

	/* Test 6: AES-256-CFB(Enc) */
	res = bench_aes_enc(srk_handle, loop, raw_mode);
	if (res != TEE_SUCCESS) {
		EMSG("bench_aes_enc failed: 0x%08x", res);
		goto out;
	}

	bench_printf("=== Benchmark complete ===\n");

out:
	if (ecc_handle)
		tpm_flush(ecc_handle);
	if (srk_handle)
		tpm_flush(srk_handle);
	ftpm_close();
	return res;
}

/* ---------- TA entry points ---------- */

TEE_Result TA_CreateEntryPoint(void)
{
	return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t __unused param_types,
				    TEE_Param __unused params[4],
				    void __unused **session)
{
	return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void __unused *session)
{
}

TEE_Result TA_InvokeCommandEntryPoint(void __unused *session,
				      uint32_t cmd,
				      uint32_t param_types,
				      TEE_Param params[4])
{
	int loop = BENCH_DEFAULT_LOOP;
	int raw_mode = 0;

	switch (cmd) {
	case TA_FTPM_BENCH_CMD_RUN:
		if (TEE_PARAM_TYPE_GET(param_types, 0) ==
		    TEE_PARAM_TYPE_VALUE_INPUT) {
			if (params[0].value.a > 0)
				loop = (int)params[0].value.a;
			raw_mode = (int)params[0].value.b;
		}
		return run_all_benchmarks(loop, raw_mode);
	default:
		EMSG("Command ID 0x%x is not supported", cmd);
		return TEE_ERROR_NOT_SUPPORTED;
	}
}
