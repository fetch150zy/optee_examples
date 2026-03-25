/*
 * Copyright (C) vvzhlw
 *
 * fTPM Benchmark TA - measures RV-fTPM performance from TEE side
 */

#ifndef __FTPM_BENCH_TA_H
#define __FTPM_BENCH_TA_H

#define TA_FTPM_BENCH_UUID \
	{ 0xd96a5b4c, 0xe3f2, 0x4817, \
		{ 0xa6, 0x95, 0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50 } }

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
