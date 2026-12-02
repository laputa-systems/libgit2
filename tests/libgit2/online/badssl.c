#include "clar_libgit2.h"

#include "git2/clone.h"

static git_repository *g_repo;

#ifdef GIT_HTTPS
static bool g_has_ssl = true;
#else
static bool g_has_ssl = false;
#endif

static bool invalid_certificate_was_accepted;

static void assert_x509_der(git_cert *cert)
{
	const git_cert_x509 *x509;
	const unsigned char *der;
	size_t content_len, length_bytes, total_len = 0, i;

	cl_assert_equal_i(GIT_CERT_X509, cert->cert_type);
	x509 = (const git_cert_x509 *)cert;
	cl_assert(x509->data != NULL);
	cl_assert(x509->len > 4);
	der = x509->data;
	cl_assert_equal_i(0x30, der[0]);

	if ((der[1] & 0x80) == 0) {
		content_len = der[1];
		length_bytes = 1;
	} else {
		length_bytes = (der[1] & 0x7f) + 1;
		cl_assert(length_bytes > 1 && length_bytes <= sizeof(size_t) + 1);
		cl_assert(x509->len >= length_bytes + 1);
		for (i = 0; i < length_bytes - 1; i++)
			total_len = (total_len << 8) | der[2 + i];
		content_len = total_len;
	}

	cl_assert_equal_i((int)x509->len, (int)(content_len + length_bytes + 1));
}

static int cert_check_assert_invalid(git_cert *cert, int valid, const char* host, void *payload)
{
	GIT_UNUSED(host); GIT_UNUSED(payload);

	cl_assert_equal_i(0, valid);
	assert_x509_der(cert);

	return GIT_ECERTIFICATE;
}

static int cert_check_accept_invalid(git_cert *cert, int valid, const char *host, void *payload)
{
	GIT_UNUSED(host); GIT_UNUSED(payload);
	cl_assert_equal_i(0, valid);
	assert_x509_der(cert);
	invalid_certificate_was_accepted = true;
	return 0;
}

void test_online_badssl__expired(void)
{
	git_clone_options opts = GIT_CLONE_OPTIONS_INIT;
	opts.fetch_opts.callbacks.certificate_check = cert_check_assert_invalid;

	if (!g_has_ssl)
		cl_skip();

	cl_git_fail_with(GIT_ECERTIFICATE,
			 git_clone(&g_repo, "https://expired.badssl.com/fake.git", "./fake", NULL));

	cl_git_fail_with(GIT_ECERTIFICATE,
			 git_clone(&g_repo, "https://expired.badssl.com/fake.git", "./fake", &opts));
}

void test_online_badssl__wrong_host(void)
{
	git_clone_options opts = GIT_CLONE_OPTIONS_INIT;
	opts.fetch_opts.callbacks.certificate_check = cert_check_assert_invalid;

	if (!g_has_ssl)
		cl_skip();

	cl_git_fail_with(GIT_ECERTIFICATE,
			 git_clone(&g_repo, "https://wrong.host.badssl.com/fake.git", "./fake", NULL));
	cl_git_fail_with(GIT_ECERTIFICATE,
			 git_clone(&g_repo, "https://wrong.host.badssl.com/fake.git", "./fake", &opts));
}

void test_online_badssl__wrong_host_certificate_override(void)
{
	git_clone_options opts = GIT_CLONE_OPTIONS_INIT;
	const git_error *error;

	if (!g_has_ssl)
		cl_skip();

	invalid_certificate_was_accepted = false;
	opts.fetch_opts.callbacks.certificate_check = cert_check_accept_invalid;
	cl_git_fail(git_clone(&g_repo, "https://wrong.host.badssl.com/fake.git", "./fake", &opts));
	cl_assert(invalid_certificate_was_accepted);

	error = git_error_last();
	cl_assert(error != NULL);
	cl_assert_equal_i(GIT_ERROR_HTTP, error->klass);
}

void test_online_badssl__self_signed(void)
{
	git_clone_options opts = GIT_CLONE_OPTIONS_INIT;
	opts.fetch_opts.callbacks.certificate_check = cert_check_assert_invalid;

	if (!g_has_ssl)
		cl_skip();

	cl_git_fail_with(GIT_ECERTIFICATE,
			 git_clone(&g_repo, "https://self-signed.badssl.com/fake.git", "./fake", NULL));
	cl_git_fail_with(GIT_ECERTIFICATE,
			 git_clone(&g_repo, "https://self-signed.badssl.com/fake.git", "./fake", &opts));
}

void test_online_badssl__old_cipher(void)
{
	git_clone_options opts = GIT_CLONE_OPTIONS_INIT;
	opts.fetch_opts.callbacks.certificate_check = cert_check_assert_invalid;

	if (!g_has_ssl)
		cl_skip();

	cl_git_fail(git_clone(&g_repo, "https://rc4.badssl.com/fake.git", "./fake", NULL));
	cl_git_fail(git_clone(&g_repo, "https://rc4.badssl.com/fake.git", "./fake", &opts));
}

void test_online_badssl__sslv3(void)
{
	if (!g_has_ssl)
		cl_skip();

	cl_git_fail(git_clone(&g_repo, "https://mailserv.baehal.com/fake.git", "./fake", NULL));
}
