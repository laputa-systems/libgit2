/*
 * Copyright (C) the libgit2 contributors. All rights reserved.
 *
 * This file is part of libgit2, distributed under the GNU GPL v2 with
 * a Linking Exception. For full terms see the included COPYING file.
 */

#include "graviola.h"

int git_hash_sha256_global_init(void)
{
	return 0;
}

int git_hash_sha256_ctx_init(git_hash_sha256_ctx *ctx)
{
	GIT_ASSERT_ARG(ctx);
	ctx->state = rustls_graviola_sha256_new();
	GIT_ERROR_CHECK_ALLOC(ctx->state);
	return 0;
}

void git_hash_sha256_ctx_cleanup(git_hash_sha256_ctx *ctx)
{
	if (ctx) {
		rustls_graviola_sha256_free(ctx->state);
		ctx->state = NULL;
	}
}

int git_hash_sha256_init(git_hash_sha256_ctx *ctx)
{
	git_hash_sha256_ctx_cleanup(ctx);
	return git_hash_sha256_ctx_init(ctx);
}

int git_hash_sha256_update(git_hash_sha256_ctx *ctx, const void *data, size_t len)
{
	GIT_ASSERT_ARG(ctx);
	if (rustls_graviola_sha256_update(ctx->state, data, len) != RUSTLS_RESULT_OK) {
		git_error_set(GIT_ERROR_SHA, "Graviola SHA256 update failed");
		return -1;
	}

	return 0;
}

int git_hash_sha256_final(unsigned char *out, git_hash_sha256_ctx *ctx)
{
	GIT_ASSERT_ARG(ctx);
	if (rustls_graviola_sha256_digest(ctx->state, out, GIT_HASH_SHA256_SIZE) != RUSTLS_RESULT_OK) {
		git_error_set(GIT_ERROR_SHA, "Graviola SHA256 digest failed");
		return -1;
	}

	return 0;
}
