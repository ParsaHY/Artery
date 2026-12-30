#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <avahi-client/client.h>
#include <avahi-client/lookup.h>
#include <avahi-client/publish.h>
#include <avahi-common/simple-watch.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SERVICE_TYPE "_artery._tcp"
#define MAX_PEERS 64
#define SERVICE_NAME_MAX 63

struct registration {
    AvahiSimplePoll *poll;
    AvahiClient *client;
    AvahiEntryGroup *group;
    int established;
    int failed;
};

static int64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static AvahiIfIndex interface_for(const char *ip) {
    struct in_addr address;
    struct ifaddrs *interfaces;
    if (inet_pton(AF_INET, ip, &address) != 1 ||
        (ntohl(address.s_addr) >> 24) == 127 || getifaddrs(&interfaces) != 0)
        return AVAHI_IF_UNSPEC;

    AvahiIfIndex index = AVAHI_IF_UNSPEC;
    for (const struct ifaddrs *it = interfaces; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET)
            continue;
        const struct sockaddr_in *local = (const struct sockaddr_in *)it->ifa_addr;
        if (local->sin_addr.s_addr == address.s_addr) {
            unsigned int found = if_nametoindex(it->ifa_name);
            if (found != 0)
                index = (AvahiIfIndex)found;
            break;
        }
    }
    freeifaddrs(interfaces);
    return index;
}

static void registration_client(AvahiClient *client, AvahiClientState state, void *data) {
    struct registration *registration = data;
    (void)client;
    if (state != AVAHI_CLIENT_S_RUNNING)
        registration->failed = 1;
}

static void registration_group(AvahiEntryGroup *group, AvahiEntryGroupState state, void *data) {
    struct registration *registration = data;
    (void)group;
    registration->established = state == AVAHI_ENTRY_GROUP_ESTABLISHED;
    if (state == AVAHI_ENTRY_GROUP_COLLISION || state == AVAHI_ENTRY_GROUP_FAILURE)
        registration->failed = 1;
}

void artery_discovery_close(struct registration *registration) {
    if (registration->client)
        avahi_client_free(registration->client);
    if (registration->poll)
        avahi_simple_poll_free(registration->poll);
    free(registration);
}

struct registration *artery_discovery_publish(const uint8_t *ip, size_t ip_len,
    const uint8_t *name, size_t name_len, uint32_t port) {
    char address[INET_ADDRSTRLEN] = {0};
    char label[SERVICE_NAME_MAX + 1] = {0};
    if (ip_len == 0 || ip_len >= sizeof(address) || name_len == 0 ||
        name_len > SERVICE_NAME_MAX || port == 0 || port > UINT16_MAX)
        return NULL;
    memcpy(address, ip, ip_len);
    for (size_t i = 0; i < name_len; ++i)
        if (name[i] < 32 || name[i] == 127)
            return NULL;
    memcpy(label, name, name_len);
    AvahiIfIndex interface = interface_for(address);
    if (interface == AVAHI_IF_UNSPEC)
        return NULL;

    struct registration *registration = calloc(1, sizeof(*registration));
    if (!registration)
        return NULL;
    registration->poll = avahi_simple_poll_new();
    if (!registration->poll)
        goto failed;
    registration->client = avahi_client_new(avahi_simple_poll_get(registration->poll),
        0, registration_client, registration, NULL);
    if (!registration->client || registration->failed)
        goto failed;
    registration->group = avahi_entry_group_new(registration->client,
        registration_group, registration);
    if (!registration->group)
        goto failed;
    char ip_record[sizeof(address) + 3];
    snprintf(ip_record, sizeof(ip_record), "ip=%s", address);
    if (avahi_entry_group_add_service(registration->group, interface, AVAHI_PROTO_INET, 0,
        label, SERVICE_TYPE, "local", NULL, (uint16_t)port, "version=3", "os=linux",
        ip_record, NULL) < 0 || avahi_entry_group_commit(registration->group) < 0)
        goto failed;

    int64_t started = monotonic_ms();
    while (!registration->established && !registration->failed) {
        int64_t now = monotonic_ms();
        if (started < 0 || now < 0 || now - started >= 2000 ||
            avahi_simple_poll_iterate(registration->poll, 100) != 0)
            goto failed;
    }
    if (registration->established && !registration->failed)
        return registration;

failed:
    artery_discovery_close(registration);
    return NULL;
}

struct peer {
    int active;
    AvahiIfIndex interface;
    char name[SERVICE_NAME_MAX + 1];
    char ip[INET_ADDRSTRLEN];
    uint16_t port;
    int linux_platform;
    AvahiServiceResolver *resolver;
};

struct discovery {
    int failed;
    struct peer peers[MAX_PEERS];
};

static void resolved(AvahiServiceResolver *resolver, AvahiIfIndex interface,
    AvahiProtocol protocol, AvahiResolverEvent event, const char *name, const char *type,
    const char *domain, const char *host, const AvahiAddress *address, uint16_t port,
    AvahiStringList *txt, AvahiLookupResultFlags flags, void *data) {
    (void)resolver; (void)interface; (void)protocol; (void)name; (void)type;
    (void)domain; (void)host; (void)flags;
    struct peer *peer = data;
    peer->port = 0;
    if (event != AVAHI_RESOLVER_FOUND || !address || address->proto != AVAHI_PROTO_INET)
        return;
    char resolved_ip[INET_ADDRSTRLEN];
    if (!avahi_address_snprint(resolved_ip, sizeof(resolved_ip), address))
        return;
    // The listener is bound to the advertised IPv4 address. Ignore other
    // addresses for the same hostname and incompatible service versions.
    char expected[sizeof(resolved_ip) + 3];
    snprintf(expected, sizeof(expected), "ip=%s", resolved_ip);
    AvahiStringList *ip = avahi_string_list_find(txt, "ip");
    AvahiStringList *version = avahi_string_list_find(txt, "version");
    if (!ip || avahi_string_list_get_size(ip) != strlen(expected) ||
        memcmp(avahi_string_list_get_text(ip), expected, strlen(expected)) != 0 ||
        !version || avahi_string_list_get_size(version) != sizeof("version=3") - 1 ||
        memcmp(avahi_string_list_get_text(version), "version=3", sizeof("version=3") - 1) != 0)
        return;
    AvahiStringList *platform = avahi_string_list_find(txt, "os");
    peer->linux_platform = platform &&
        avahi_string_list_get_size(platform) == sizeof("os=linux") - 1 &&
        memcmp(avahi_string_list_get_text(platform), "os=linux", sizeof("os=linux") - 1) == 0;
    strcpy(peer->ip, resolved_ip);
    peer->port = port;
}

static void browsed(AvahiServiceBrowser *browser, AvahiIfIndex interface,
    AvahiProtocol protocol, AvahiBrowserEvent event, const char *name, const char *type,
    const char *domain, AvahiLookupResultFlags flags, void *data) {
    struct discovery *discovery = data;
    if (event == AVAHI_BROWSER_FAILURE)
        discovery->failed = 1;
    if ((event != AVAHI_BROWSER_NEW && event != AVAHI_BROWSER_REMOVE) ||
        (flags & AVAHI_LOOKUP_RESULT_LOCAL) || !name || strlen(name) > SERVICE_NAME_MAX)
        return;

    struct peer *vacant = NULL;
    for (size_t i = 0; i < MAX_PEERS; ++i) {
        struct peer *peer = &discovery->peers[i];
        if (peer->active && peer->interface == interface && strcmp(peer->name, name) == 0) {
            if (event == AVAHI_BROWSER_REMOVE) {
                avahi_service_resolver_free(peer->resolver);
                memset(peer, 0, sizeof(*peer));
            }
            return;
        }
        if (!peer->active && !vacant)
            vacant = peer;
    }
    if (!vacant || event != AVAHI_BROWSER_NEW)
        return;
    vacant->active = 1;
    vacant->interface = interface;
    strcpy(vacant->name, name);
    vacant->resolver = avahi_service_resolver_new(avahi_service_browser_get_client(browser),
        interface, protocol, name, type, domain, AVAHI_PROTO_INET, 0, resolved, vacant);
    if (!vacant->resolver)
        memset(vacant, 0, sizeof(*vacant));
}

static void discovery_client(AvahiClient *client, AvahiClientState state, void *data) {
    struct discovery *discovery = data;
    (void)client;
    if (state == AVAHI_CLIENT_FAILURE)
        discovery->failed = 1;
}

int32_t artery_discovery_scan(uint8_t *output, size_t capacity) {
    struct discovery discovery = {0};
    AvahiSimplePoll *poll = avahi_simple_poll_new();
    if (!poll)
        return -1;
    AvahiClient *client = avahi_client_new(avahi_simple_poll_get(poll),
        0, discovery_client, &discovery, NULL);
    int32_t used = -1;
    int64_t started = monotonic_ms();
    if (client && started >= 0 && avahi_service_browser_new(client, AVAHI_IF_UNSPEC,
        AVAHI_PROTO_INET, SERVICE_TYPE, "local", 0, browsed, &discovery)) {
        while (!discovery.failed) {
            int64_t now = monotonic_ms();
            if (now < 0 || avahi_simple_poll_iterate(poll, 100) != 0)
                break;
            if (now - started >= 2000) {
                used = 0;
                break;
            }
        }
    }
    if (used == 0) {
        for (size_t i = 0; i < MAX_PEERS; ++i) {
            struct peer *peer = &discovery.peers[i];
            if (!peer->port)
                continue;
            // Escape bytes outside printable ASCII to keep untrusted labels
            // from injecting terminal control sequences or fake output rows.
            char label[SERVICE_NAME_MAX + 1];
            for (size_t j = 0; j <= strlen(peer->name); ++j) {
                unsigned char byte = (unsigned char)peer->name[j];
                label[j] = byte && (byte < 32 || byte > 126) ? '?' : (char)byte;
            }
            size_t remaining = capacity - (size_t)used;
            int written = snprintf((char *)output + used, remaining, "%s:%u  %s%s\n",
                peer->ip, (unsigned int)peer->port, label, peer->linux_platform ? " (Linux)" : "");
            if (written < 0 || (size_t)written >= remaining)
                break;
            used += written;
        }
    }
    if (client)
        avahi_client_free(client);
    avahi_simple_poll_free(poll);
    return used;
}
