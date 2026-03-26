/*
 * Copyright (C) vvzhlw
 *
 * Host application for fTPM TA TEE Benchmark.
 * Invokes the benchmark TA which runs all TPM tests from TEE side.
 */

#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tee_client_api.h>

#include <ftpm_bench_ta.h>

int main(int argc, char *argv[])
{
	TEEC_Context ctx;
	TEEC_Session sess;
	TEEC_Operation op;
	TEEC_UUID uuid = TA_FTPM_BENCH_UUID;
	TEEC_Result res;
	uint32_t origin;
	uint32_t loop = 1000;
	uint32_t raw_mode = 0;
	int i;

	for (i = 1; i < argc; i++) {
		if (strncmp(argv[i], "-loop=", 6) == 0) {
			loop = (uint32_t)atoi(argv[i] + 6);
			if (loop < 1)
				loop = 1;
		} else if (strcmp(argv[i], "-raw") == 0) {
			raw_mode = 1;
		} else if (strcmp(argv[i], "-h") == 0 ||
			   strcmp(argv[i], "--help") == 0) {
			printf("Usage: %s [-loop=N] [-raw]\n", argv[0]);
			printf("  -loop=N  Number of iterations (default 1000)\n");
			printf("  -raw     Output raw CSV data per iteration\n");
			return 0;
		}
	}

	printf("fTPM TA TEE Benchmark: loop=%u, raw=%u\n", loop, raw_mode);

	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_InitializeContext failed: 0x%x", res);

	res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC,
			       NULL, NULL, &origin);
	if (res != TEEC_SUCCESS)
		errx(1, "TEEC_OpenSession failed: 0x%x origin 0x%x",
		     res, origin);

	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
					 TEEC_NONE,
					 TEEC_NONE,
					 TEEC_NONE);
	op.params[0].value.a = loop;
	op.params[0].value.b = raw_mode;

	res = TEEC_InvokeCommand(&sess, TA_FTPM_BENCH_CMD_RUN, &op, &origin);
	if (res != TEEC_SUCCESS)
		errx(1, "Benchmark failed: 0x%x origin 0x%x", res, origin);

	printf("Benchmark completed.\n");

	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);
	return 0;
}
