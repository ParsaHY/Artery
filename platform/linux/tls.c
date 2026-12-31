#define _POSIX_C_SOURCE 200809L
#include "tls.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

struct artery_tls {
    SSL *ssl;
    X509 *trusted;
    int verified;
};

static FILE *open_pem(const uint8_t *path, size_t len, int secret)
{
    char name[4096];
    if (!len || len >= sizeof(name) || memchr(path, 0, len)) return NULL;
    memcpy(name, path, len);
    name[len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd == -1) return NULL;
    struct stat info;
    if (fstat(fd, &info) == -1 || !S_ISREG(info.st_mode) ||
        info.st_size <= 0 || info.st_size > 65536 ||
        (secret && (info.st_uid != geteuid() || (info.st_mode & 077) != 0))) {
        close(fd);
        return NULL;
    }
    FILE *file = fdopen(fd, "r");
    if (!file) close(fd);
    return file;
}

int32_t artery_tls_init(void)
{
    struct sigaction action = { .sa_handler = SIG_IGN };
    sigemptyset(&action.sa_mask);
    return sigaction(SIGPIPE, &action, NULL);
}

static X509 *load_cert(const uint8_t *path, size_t len)
{
    FILE *file = open_pem(path, len, 0);
    if (!file) return NULL;
    X509 *cert = PEM_read_X509(file, NULL, NULL, NULL);
    fclose(file);
    return cert;
}

static int no_passphrase(char *buffer, int size, int writing, void *data)
{
    (void)buffer;
    (void)size;
    (void)writing;
    (void)data;
    return 0;
}

static EVP_PKEY *load_key(const uint8_t *path, size_t len)
{
    FILE *file = open_pem(path, len, 1);
    if (!file) return NULL;
    EVP_PKEY *key = PEM_read_PrivateKey(file, NULL, no_passphrase, NULL);
    fclose(file);
    return key;
}

static X509 *parse_peer(const uint8_t *bytes, size_t len)
{
    static const char begin[] = "-----BEGIN CERTIFICATE-----\n";
    if (len <= sizeof(begin) - 1 || len > 65536 ||
        memcmp(bytes, begin, sizeof(begin) - 1) != 0) return NULL;
    BIO *pem = BIO_new_mem_buf(bytes, (int)len);
    if (!pem) return NULL;
    X509 *cert = PEM_read_bio_X509(pem, NULL, NULL, NULL);
    char tail;
    while (BIO_read(pem, &tail, 1) == 1) {
        if (tail != '\n' && tail != '\r' && tail != ' ' && tail != '\t') {
            X509_free(cert);
            cert = NULL;
            break;
        }
    }
    BIO_free(pem);
    return cert;
}

int32_t artery_tls_validate_peer(const uint8_t *bytes, size_t len)
{
    ERR_clear_error();
    X509 *cert = parse_peer(bytes, len);
    int valid = cert && X509_check_ca(cert) == 0 &&
        X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
        X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
    X509_free(cert);
    ERR_clear_error();
    return valid;
}

void artery_tls_free(struct artery_tls *tls)
{
    if (!tls) return;
    SSL_free(tls->ssl);
    X509_free(tls->trusted);
    free(tls);
    ERR_clear_error();
}

struct artery_tls *artery_tls_open(int32_t fd, uint32_t server,
    const uint8_t *cert, size_t cert_len, const uint8_t *key, size_t key_len,
    const uint8_t *trusted, size_t trusted_len)
{
    ERR_clear_error();
    int flags = fcntl(fd, F_GETFL);
    if (flags == -1 || !(flags & O_NONBLOCK) || server > 1) return NULL;

    struct artery_tls *tls = calloc(1, sizeof(*tls));
    if (!tls) return NULL;
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    X509 *identity = load_cert(cert, cert_len);
    EVP_PKEY *private_key = load_key(key, key_len);
    tls->trusted = parse_peer(trusted, trusted_len);
    if (!ctx || !identity || !private_key || !tls->trusted ||
        X509_check_ca(tls->trusted) != 0 ||
        !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_num_tickets(ctx, 0) ||
        !SSL_CTX_use_certificate(ctx, identity) ||
        !SSL_CTX_use_PrivateKey(ctx, private_key) ||
        !SSL_CTX_check_private_key(ctx) ||
        !X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), tls->trusted) ||
        !X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(ctx),
            X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_CHECK_SS_SIGNATURE)) {
        goto done;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_verify_depth(ctx, 0);
    SSL_CTX_set_max_cert_list(ctx, 65536);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    tls->ssl = SSL_new(ctx);
    if (!tls->ssl || !SSL_set_fd(tls->ssl, fd)) {
        SSL_free(tls->ssl);
        tls->ssl = NULL;
        goto done;
    }
    if (server) SSL_set_accept_state(tls->ssl);
    else SSL_set_connect_state(tls->ssl);

done:
    SSL_CTX_free(ctx);
    X509_free(identity);
    EVP_PKEY_free(private_key);
    if (!tls->ssl) {
        artery_tls_free(tls);
        tls = NULL;
    }
    ERR_clear_error();
    return tls;
}

static int32_t status(struct artery_tls *tls, int result)
{
    int system_error = errno;
    switch (SSL_get_error(tls->ssl, result)) {
    case SSL_ERROR_WANT_READ: return ARTERY_TLS_WANT_READ;
    case SSL_ERROR_WANT_WRITE: return ARTERY_TLS_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN: return ARTERY_TLS_CLOSED;
    case SSL_ERROR_SYSCALL:
        if (tls->verified && (system_error == 0 || system_error == ECONNRESET ||
            system_error == EPIPE || system_error == ETIMEDOUT))
            return ARTERY_TLS_INTERRUPTED;
        return ARTERY_TLS_ERROR;
    case SSL_ERROR_SSL: {
        unsigned long error = ERR_peek_error();
        if (tls->verified && ERR_GET_LIB(error) == ERR_LIB_SSL &&
            ERR_GET_REASON(error) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
            return ARTERY_TLS_INTERRUPTED;
        return ARTERY_TLS_ERROR;
    }
    default: return ARTERY_TLS_ERROR;
    }
}

int32_t artery_tls_handshake(struct artery_tls *tls)
{
    ERR_clear_error();
    errno = 0;
    int result = SSL_do_handshake(tls->ssl);
    if (result != 1) return status(tls, result);
    X509 *peer = SSL_get0_peer_certificate(tls->ssl);
    unsigned char actual[EVP_MAX_MD_SIZE], expected[EVP_MAX_MD_SIZE];
    unsigned int actual_len = 0, expected_len = 0;
    if (!peer || SSL_get_verify_result(tls->ssl) != X509_V_OK ||
        !X509_digest(peer, EVP_sha256(), actual, &actual_len) ||
        !X509_digest(tls->trusted, EVP_sha256(), expected, &expected_len) ||
        actual_len != 32 || expected_len != 32 ||
        CRYPTO_memcmp(actual, expected, 32) != 0) return ARTERY_TLS_ERROR;
    tls->verified = 1;
    return 0;
}

int32_t artery_tls_read(struct artery_tls *tls, uint8_t *out, size_t len)
{
    if (!tls->verified || !len || len > 262144) return ARTERY_TLS_ERROR;
    ERR_clear_error();
    size_t count = 0;
    errno = 0;
    int result = SSL_read_ex(tls->ssl, out, len, &count);
    return result == 1 ? (int32_t)count : status(tls, result);
}

int32_t artery_tls_write(struct artery_tls *tls, const uint8_t *data, size_t len)
{
    if (!tls->verified || !len || len > 262144) return ARTERY_TLS_ERROR;
    ERR_clear_error();
    size_t count = 0;
    errno = 0;
    int result = SSL_write_ex(tls->ssl, data, len, &count);
    return result == 1 ? (int32_t)count : status(tls, result);
}

int32_t artery_tls_shutdown(struct artery_tls *tls, uint32_t send_only)
{
    if (!tls->verified) return ARTERY_TLS_ERROR;
    ERR_clear_error();
    errno = 0;
    int result = SSL_shutdown(tls->ssl);
    if (result == 1) return 0;
    if (result == 0) return send_only ? 0 : ARTERY_TLS_WANT_READ;
    return status(tls, result);
}
