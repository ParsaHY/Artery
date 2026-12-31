#ifndef ARTERY_LINUX_TLS_H
#define ARTERY_LINUX_TLS_H

#include <stddef.h>
#include <stdint.h>

/* One caller per handle. The caller owns the already nonblocking socket.
 * Paths are local configuration, encoded as byte slices without terminators.
 * Read/write return progress or a negative status. Handshake/shutdown return
 * zero on success or a negative status. On WANT, wait for socket readiness
 * in the stated direction and retry with the same length and payload.
 * The application owns deadlines and cancellation. Free before closing fd.
 */
enum artery_tls_status {
    ARTERY_TLS_ERROR = -1,
    ARTERY_TLS_WANT_READ = -2,
    ARTERY_TLS_WANT_WRITE = -3,
    ARTERY_TLS_CLOSED = -4,
    ARTERY_TLS_INTERRUPTED = -5
};

struct artery_tls;
/* One-shot CLI initialization. Suppress SIGPIPE so TLS writes report errors. */
int32_t artery_tls_init(void);
int32_t artery_tls_validate_peer(const uint8_t *bytes, size_t len);
struct artery_tls *artery_tls_open(int32_t fd, uint32_t server,
    const uint8_t *cert, size_t cert_len, const uint8_t *key, size_t key_len,
    const uint8_t *trusted, size_t trusted_len);
int32_t artery_tls_handshake(struct artery_tls *tls);
int32_t artery_tls_read(struct artery_tls *tls, uint8_t *out, size_t len);
int32_t artery_tls_write(struct artery_tls *tls, const uint8_t *data, size_t len);
int32_t artery_tls_shutdown(struct artery_tls *tls, uint32_t send_only);
void artery_tls_free(struct artery_tls *tls);

#endif
