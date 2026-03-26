/*
 * Copyright (C) vvzhlw
 *
 * fTPM Benchmark TA - measures OP-TEE fTPM TA performance from TEE side
 */

#ifndef __FTPM_BENCH_TA_H
#define __FTPM_BENCH_TA_H

/* UUID: a7b8c9d0-e1f2-4a5b-8c6d-7e8f9a0b1c2d */
#define TA_FTPM_BENCH_UUID \
	{ 0xa7b8c9d0, 0xe1f2, 0x4a5b, \
		{ 0x8c, 0x6d, 0x7e, 0x8f, 0x9a, 0x0b, 0x1c, 0x2d } }

/*
 * TA_FTPM_BENCH_CMD_RUN - Run all benchmark tests
 *
 * param[0] (value) a: iteration count, b: output_raw (0=summary, 1=csv)
 * param[1] unused
 * param[2] unused
 * param[3] unused
 *
 * Results are printed via TA trace output (IMSG).
 */
#define TA_FTPM_BENCH_CMD_RUN		0

#endif /* __FTPM_BENCH_TA_H */
