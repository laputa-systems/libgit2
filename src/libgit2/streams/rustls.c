/*
 * Copyright (C) the libgit2 contributors. All rights reserved.
 *
 * This file is part of libgit2, distributed under the GNU GPL v2 with
 * a Linking Exception. For full terms see the included COPYING file.
 */

#include "streams/rustls.h"

#ifdef GIT_RUSTLS_GRAVIOLA

#include <errno.h>
#include <limits.h>
#include <sys/stat.h>

#include "alloc.h"
#include "runtime.h"
#include "stream.h"
#include "streams/socket.h"
#include "git2/transport.h"
#include "str.h"
#include "thread.h"
#include "fs_path.h"

#include <rustls.h>

#ifndef GIT_DEFAULT_CERT_LOCATION
#define GIT_DEFAULT_CERT_LOCATION NULL
#endif

typedef struct {
	git_stream parent;
	git_stream *io;
	bool owned;
	bool connected;
	bool eof;
	bool cert_seen;
	bool cert_valid;
	int io_error;
	char *host;
	const struct rustls_client_config *config;
	struct rustls_connection *conn;
	git_cert_x509 cert_info;
} rustls_stream;

static git_mutex rustls_verifier_lock;
static bool rustls_verifier_lock_initialized;
static struct rustls_server_cert_verifier *rustls_custom_verifier;

typedef struct {
	struct rustls_root_cert_store_builder *builder;
} rustls_root_load_data;

static int rustls_set_error(rustls_result result, const char *context)
{
	char message[256];
	size_t message_len = 0;

	rustls_error(result, message, sizeof(message), &message_len);
	if (message_len >= sizeof(message))
		message_len = sizeof(message) - 1;
	message[message_len] = '\0';

	git_error_set(GIT_ERROR_SSL, "%s: %s", context, message);
	return -1;
}

static int rustls_io_error(rustls_stream *st, rustls_io_result result, const char *context)
{
	if (st->io_error < 0)
		return st->io_error;

	git_error_set(GIT_ERROR_NET, "%s: %s", context, strerror(result));
	return -1;
}

static int rustls_load_root_file(rustls_root_load_data *data, const char *path, bool strict)
{
	rustls_result result = rustls_root_cert_store_builder_load_roots_from_file(
		data->builder, path, strict);
	if (result != RUSTLS_RESULT_OK)
		return rustls_set_error(result, "failed to load trusted certificates");

	return 0;
}

static int rustls_load_root_directory_entry(void *payload, git_str *path)
{
	rustls_root_load_data *data = payload;

	if (!git_fs_path_isfile(path->ptr))
		return 0;

	return rustls_load_root_file(data, path->ptr, false);
}

int git_rustls__set_cert_location(const char *file, const char *path)
{
	struct rustls_root_cert_store_builder *roots_builder = NULL;
	const struct rustls_root_cert_store *roots = NULL;
	struct rustls_web_pki_server_cert_verifier_builder *verifier_builder = NULL;
	struct rustls_server_cert_verifier *verifier = NULL;
	rustls_root_load_data load_data;
	git_str directory = GIT_STR_INIT;
	struct rustls_server_cert_verifier *old_verifier;
	rustls_result result;
	int error = -1;

	if (!rustls_verifier_lock_initialized) {
		git_error_set(GIT_ERROR_SSL, "Rustls certificate settings are not initialized");
		return -1;
	}

	if (!file && !path) {
		if (git_mutex_lock(&rustls_verifier_lock) != 0) {
			git_error_set(GIT_ERROR_SSL, "failed to lock Rustls certificate settings");
			return -1;
		}
		old_verifier = rustls_custom_verifier;
		rustls_custom_verifier = NULL;
		git_mutex_unlock(&rustls_verifier_lock);
		rustls_server_cert_verifier_free(old_verifier);
		return 0;
	}

	roots_builder = rustls_root_cert_store_builder_new();
	if (!roots_builder) {
		git_error_set_oom();
		goto cleanup;
	}
	load_data.builder = roots_builder;

	if (file && rustls_load_root_file(&load_data, file, true) < 0)
		goto cleanup;

	if (path) {
		int path_error;
		if (git_str_puts(&directory, path) < 0)
			goto cleanup;

		if ((path_error = git_fs_path_direach(&directory, 0, rustls_load_root_directory_entry, &load_data)) < 0) {
			error = path_error;
			goto cleanup;
		}
	}

	result = rustls_root_cert_store_builder_build(roots_builder, &roots);
	if (result != RUSTLS_RESULT_OK) {
		rustls_set_error(result, "failed to build trusted root store");
		goto cleanup;
	}

	verifier_builder = rustls_web_pki_server_cert_verifier_builder_new(roots);
	if (!verifier_builder) {
		git_error_set_oom();
		goto cleanup;
	}

	result = rustls_web_pki_server_cert_verifier_builder_build(verifier_builder, &verifier);
	if (result != RUSTLS_RESULT_OK) {
		rustls_set_error(result, "failed to build certificate verifier");
		goto cleanup;
	}

	if (!rustls_verifier_lock_initialized || git_mutex_lock(&rustls_verifier_lock) != 0) {
		git_error_set(GIT_ERROR_SSL, "failed to lock Rustls certificate settings");
		goto cleanup;
	}
	old_verifier = rustls_custom_verifier;
	rustls_custom_verifier = verifier;
	verifier = NULL;
	git_mutex_unlock(&rustls_verifier_lock);
	rustls_server_cert_verifier_free(old_verifier);
	error = 0;

cleanup:
	git_str_dispose(&directory);
	rustls_server_cert_verifier_free(verifier);
	rustls_web_pki_server_cert_verifier_builder_free(verifier_builder);
	rustls_root_cert_store_free(roots);
	rustls_root_cert_store_builder_free(roots_builder);
	return error;
}

static void rustls_stream_global_shutdown(void)
{
	struct rustls_server_cert_verifier *verifier;

	if (!rustls_verifier_lock_initialized)
		return;

	if (git_mutex_lock(&rustls_verifier_lock) == 0) {
		verifier = rustls_custom_verifier;
		rustls_custom_verifier = NULL;
		git_mutex_unlock(&rustls_verifier_lock);
		rustls_server_cert_verifier_free(verifier);
	}

	git_mutex_free(&rustls_verifier_lock);
	rustls_verifier_lock_initialized = false;
}

static rustls_result rustls_observe_server_certificate(
	void *userdata,
	const struct rustls_verify_server_cert_params *params,
	bool valid)
{
	rustls_stream *st = userdata;
	uint8_t *der;

	if (!st || !params || !params->end_entity_cert_der.data || !params->end_entity_cert_der.len)
		return RUSTLS_RESULT_INVALID_PARAMETER;

	der = git__malloc(params->end_entity_cert_der.len);
	if (!der) {
		git_error_set_oom();
		return RUSTLS_RESULT_IO;
	}

	memcpy(der, params->end_entity_cert_der.data, params->end_entity_cert_der.len);
	git__free(st->cert_info.data);
	st->cert_info.data = der;
	st->cert_info.len = params->end_entity_cert_der.len;
	st->cert_info.parent.cert_type = GIT_CERT_X509;
	st->cert_seen = true;
	st->cert_valid = valid;
	return RUSTLS_RESULT_OK;
}

static rustls_io_result git_rustls__read_callback(
	void *payload,
	uint8_t *buffer,
	size_t len,
	size_t *read_len)
{
	rustls_stream *st = payload;
	ssize_t result;

	result = git_stream_read(st->io, buffer, len);
	if (result < 0) {
		st->io_error = (int)result;
		return EIO;
	}

	*read_len = (size_t)result;
	if (result == 0)
		st->eof = true;

	return 0;
}

static rustls_io_result git_rustls__write_callback(
	void *payload,
	const uint8_t *buffer,
	size_t len,
	size_t *written_len)
{
	rustls_stream *st = payload;
	ssize_t result;

	result = git_stream_write(st->io, (const char *)buffer, len, 0);
	if (result < 0) {
		st->io_error = (int)result;
		return EIO;
	}

	if (result == 0 && len > 0) {
		st->io_error = GIT_EEOF;
		return EPIPE;
	}

	*written_len = (size_t)result;
	return 0;
}

static int rustls_flush(rustls_stream *st)
{
	while (rustls_connection_wants_write(st->conn)) {
		size_t written = 0;
		rustls_io_result result = rustls_connection_write_tls(
		st->conn, git_rustls__write_callback, st, &written);

		if (result != 0)
			return rustls_io_error(st, result, "failed to write TLS data");

		if (written == 0) {
			git_error_set(GIT_ERROR_NET, "TLS output made no progress");
			return -1;
		}
	}

	return 0;
}

static int rustls_read_tls(rustls_stream *st)
{
	size_t read_len = 0;
	rustls_io_result io_result = rustls_connection_read_tls(
		st->conn, git_rustls__read_callback, st, &read_len);
	rustls_result result;

	if (io_result != 0)
		return rustls_io_error(st, io_result, "failed to read TLS data");

	if (read_len == 0) {
		if (st->eof) {
			git_error_set(GIT_ERROR_NET, "unexpected EOF while reading TLS data");
			return GIT_EEOF;
		}

		git_error_set(GIT_ERROR_NET, "TLS read made no progress");
		return -1;
	}

	result = rustls_connection_process_new_packets(st->conn);
	if (result != RUSTLS_RESULT_OK)
		return rustls_set_error(result, "failed to process TLS data");

	return 0;
}

static int rustls_connect(git_stream *stream)
{
	rustls_stream *st = (rustls_stream *)stream;
	int error;

	if (st->owned && (error = git_stream_connect(st->io)) < 0)
		return error;

	while (rustls_connection_is_handshaking(st->conn)) {
		if ((error = rustls_flush(st)) < 0)
			return error;

		if (rustls_connection_wants_read(st->conn)) {
			if ((error = rustls_read_tls(st)) < 0)
				return error;
		}
	}

	if ((error = rustls_flush(st)) < 0)
		return error;

	st->connected = true;
	if (!st->cert_seen) {
		git_error_set(GIT_ERROR_SSL, "the server did not provide a certificate");
		return -1;
	}
	if (!st->cert_valid) {
		git_error_set(GIT_ERROR_SSL, "the SSL certificate is invalid");
		return GIT_ECERTIFICATE;
	}

	return 0;
}

static int git_rustls__certificate(git_cert **out, git_stream *stream)
{
	rustls_stream *st = (rustls_stream *)stream;
	if (!st->cert_seen || !st->cert_info.data) {
		git_error_set(GIT_ERROR_SSL, "the server did not provide a certificate");
		return -1;
	}

	*out = &st->cert_info.parent;
	return 0;
}

static int rustls_set_proxy(git_stream *stream, const git_proxy_options *proxy_opts)
{
	rustls_stream *st = (rustls_stream *)stream;
	return git_stream_set_proxy(st->io, proxy_opts);
}

static ssize_t rustls_write(git_stream *stream, const char *data, size_t len, int flags)
{
	rustls_stream *st = (rustls_stream *)stream;
	size_t written = 0;
	rustls_result result;
	int error;

	GIT_UNUSED(flags);

	result = rustls_connection_write(st->conn, (const uint8_t *)data, len, &written);
	if (result != RUSTLS_RESULT_OK)
		return rustls_set_error(result, "failed to write plaintext");

	if ((error = rustls_flush(st)) < 0)
		return error;

	return (ssize_t)written;
}

static ssize_t rustls_read(git_stream *stream, void *data, size_t len)
{
	rustls_stream *st = (rustls_stream *)stream;
	size_t read_len = 0;
	rustls_result result;
	int error;

	for (;;) {
		result = rustls_connection_read(st->conn, data, len, &read_len);
		if (result == RUSTLS_RESULT_OK)
			return (ssize_t)read_len;
		if (result == RUSTLS_RESULT_UNEXPECTED_EOF) {
			git_error_set(GIT_ERROR_SSL, "SSL error: received early EOF");
			return GIT_EEOF;
		}
		if (result != RUSTLS_RESULT_PLAINTEXT_EMPTY)
			return rustls_set_error(result, "failed to read plaintext");

		if ((error = rustls_read_tls(st)) < 0)
			return error;
	}
}

static int rustls_close(git_stream *stream)
{
	rustls_stream *st = (rustls_stream *)stream;
	int error = 0;

	if (st->connected) {
		rustls_connection_send_close_notify(st->conn);
		error = rustls_flush(st);
		st->connected = false;
	}

	if (st->owned) {
		int close_error = git_stream_close(st->io);
		if (error == 0)
			error = close_error;
	}

	return error;
}

static void rustls_free(git_stream *stream)
{
	rustls_stream *st = (rustls_stream *)stream;

	if (st->owned)
		git_stream_free(st->io);

	rustls_connection_free(st->conn);
	rustls_client_config_free(st->config);
	git__free(st->host);
	git__free(st->cert_info.data);
	git__free(st);
}

static int rustls_stream_wrap(
	git_stream **out,
	git_stream *in,
	const char *host,
	bool owned)
{
	rustls_stream *st = NULL;
	struct rustls_client_config_builder *builder = NULL;
	struct rustls_server_cert_verifier *verifier = NULL;
	rustls_result result;

	GIT_ASSERT_ARG(out);
	GIT_ASSERT_ARG(in);
	GIT_ASSERT_ARG(host);

	st = git__calloc(1, sizeof(rustls_stream));
	GIT_ERROR_CHECK_ALLOC(st);
	st->io = in;
	st->owned = owned;
	st->host = git__strdup(host);
	if (!st->host) {
		git_error_set_oom();
		goto on_error;
	}

	builder = rustls_client_config_builder_new();
	if (!builder) {
		git_error_set(GIT_ERROR_SSL, "failed to create Rustls client config");
		goto on_error;
	}

	if (git_mutex_lock(&rustls_verifier_lock) != 0) {
		git_error_set(GIT_ERROR_SSL, "failed to lock Rustls certificate settings");
		goto on_error;
	}
	if (rustls_custom_verifier) {
		rustls_client_config_builder_set_server_verifier(builder, rustls_custom_verifier);
		result = rustls_client_config_builder_dangerous_set_delegated_certificate_verifier(
			builder, rustls_custom_verifier, rustls_observe_server_certificate);
		git_mutex_unlock(&rustls_verifier_lock);
	} else {
		git_mutex_unlock(&rustls_verifier_lock);
		result = rustls_platform_server_cert_verifier(&verifier);
		if (result != RUSTLS_RESULT_OK) {
			rustls_set_error(result, "failed to load platform trust store");
			goto on_error;
		}
		rustls_client_config_builder_set_server_verifier(builder, verifier);
		result = rustls_client_config_builder_dangerous_set_delegated_certificate_verifier(
			builder, verifier, rustls_observe_server_certificate);
	}
	if (result != RUSTLS_RESULT_OK) {
		rustls_set_error(result, "failed to configure certificate observer");
		goto on_error;
	}

	result = rustls_client_config_builder_build(builder, &st->config);
	builder = NULL;
	rustls_server_cert_verifier_free(verifier);
	verifier = NULL;
	if (result != RUSTLS_RESULT_OK) {
		rustls_set_error(result, "failed to build Rustls client config");
		goto on_error;
	}

	result = rustls_client_connection_new(st->config, st->host, &st->conn);
	if (result != RUSTLS_RESULT_OK) {
		rustls_set_error(result, "failed to create Rustls connection");
		goto on_error;
	}
	rustls_connection_set_userdata(st->conn, st);

	st->parent.version = GIT_STREAM_VERSION;
	st->parent.encrypted = 1;
	st->parent.proxy_support = git_stream_supports_proxy(st->io);
	st->parent.connect = rustls_connect;
	st->parent.certificate = git_rustls__certificate;
	st->parent.set_proxy = rustls_set_proxy;
	st->parent.read = rustls_read;
	st->parent.write = rustls_write;
	st->parent.close = rustls_close;
	st->parent.free = rustls_free;

	*out = (git_stream *)st;
	return 0;

on_error:
	rustls_client_config_builder_free(builder);
	rustls_server_cert_verifier_free(verifier);
	if (st) {
		rustls_connection_free(st->conn);
		rustls_client_config_free(st->config);
		git__free(st->host);
		git__free(st);
	}
	return -1;
}

int git_rustls_stream_global_init(void)
{
	struct rustls_str version = rustls_version();
	const char *default_location = GIT_DEFAULT_CERT_LOCATION;
	size_t i;
	int error;
	static const char provider[] = "/graviola";

	for (i = 0; i + sizeof(provider) - 1 <= version.len; i++) {
		if (memcmp(version.data + i, provider, sizeof(provider) - 1) == 0)
			break;
	}
	if (i + sizeof(provider) - 1 > version.len) {
		git_error_set(GIT_ERROR_SSL,
			"the configured rustls-ffi library was not built with Graviola");
		return -1;
	}

	if (rustls_verifier_lock_initialized)
		return 0;

	if (git_mutex_init(&rustls_verifier_lock) != 0) {
		git_error_set(GIT_ERROR_SSL, "failed to initialize Rustls certificate settings");
		return -1;
	}
	rustls_verifier_lock_initialized = true;

	if (default_location) {
		int error = git_fs_path_isdir(default_location) ?
			git_rustls__set_cert_location(NULL, default_location) :
			git_rustls__set_cert_location(default_location, NULL);
		if (error < 0) {
			rustls_stream_global_shutdown();
			return error;
		}
	}

	if ((error = git_runtime_shutdown_register(rustls_stream_global_shutdown)) < 0) {
		rustls_stream_global_shutdown();
		return error;
	}

	return 0;
}

int git_rustls_stream_wrap(git_stream **out, git_stream *in, const char *host)
{
	return rustls_stream_wrap(out, in, host, false);
}

int git_rustls_stream_new(git_stream **out, const char *host, const char *port)
{
	git_stream *io = NULL;
	int error;

	GIT_ASSERT_ARG(out);
	GIT_ASSERT_ARG(host);
	GIT_ASSERT_ARG(port);

	if ((error = git_socket_stream_new(&io, host, port)) < 0)
		return error;

	if ((error = rustls_stream_wrap(out, io, host, true)) < 0) {
		git_stream_close(io);
		git_stream_free(io);
	}

	return error;
}

#else

int git_rustls_stream_global_init(void)
{
	return 0;
}

#endif
