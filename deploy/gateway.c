// macOS launchd socket activation and kernel credentials. No HTTP parsing here.
#include <node_api.h>
#include <launch.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <regex.h>
#include <pwd.h>

static napi_value number(napi_env env, int value) {
    napi_value result;
    if (value < 0 || napi_create_int32(env, value, &result) != napi_ok) {
        napi_throw_error(env, NULL, "unverified gateway socket");
        return NULL;
    }
    return result;
}
static napi_value peer(napi_env env, napi_callback_info info) {
    napi_value arg;
    size_t n = 1;
    int32_t fd;
    uid_t uid;
    gid_t gid;
    if (napi_get_cb_info(env, info, &n, &arg, NULL, NULL) != napi_ok ||
        n != 1 || napi_get_value_int32(env, arg, &fd) != napi_ok ||
        fd < 0 || getpeereid(fd, &uid, &gid) < 0)
        return number(env, -1);
    return number(env, (int)uid);
}
static napi_value gateway(napi_env env, napi_callback_info info) {
    (void)info;
    struct passwd *user = getpwnam("_bacens_tls_gateway");
    return number(env, user && user->pw_uid > 0 ? (int)user->pw_uid : -1);
}
static napi_value checked(napi_env env, int fd);
static napi_value activate(napi_env env, napi_callback_info info) {
    (void)info;
    int *fds = NULL;
    size_t count = 0;
    if (launch_activate_socket("Firewalla", &fds, &count)) return number(env, -1);
    int fd = count == 1 ? fds[0] : -1;
    free(fds);
    return checked(env, fd);
}
static napi_value inherited(napi_env env, napi_callback_info info) {
    (void)info;
    return checked(env, 3);
}
static napi_value checked(napi_env env, int fd) {
    int type = 0;
    struct sockaddr_un name = {0};
    socklen_t len = sizeof(name), size = sizeof(type);
    if (fd < 0 || getsockname(fd, (struct sockaddr *)&name, &len) ||
        name.sun_family != AF_UNIX ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_STREAM)
        return number(env, -1);
    name.sun_path[sizeof(name.sun_path)-1] = 0;
    regex_t expected;
    if (regcomp(&expected, "^(/private)?/var/(db/bacens-lan-tls/backend/firewalla-mcp[.]sock|run/com[.]apple[.]launchd[.][A-Za-z0-9]{8,32}/Firewalla)$", REG_EXTENDED|REG_NOSUB))
        return number(env, -1);
    int match = regexec(&expected, name.sun_path, 0, NULL, 0);
    regfree(&expected);
    // Darwin can return ENOPROTOOPT for SO_ACCEPTCONN on a launchd Unix
    // stream. Reassert listen on the verified bound descriptor. This cannot
    // create a new address or substitute a TCP socket.
    return number(env, match || listen(fd, 64) != 0 ? -1 : fd);
}
NAPI_MODULE_INIT() {
    napi_property_descriptor properties[] = {
        {.utf8name="activate", .method=activate},
        {.utf8name="inherited", .method=inherited},
        {.utf8name="peer", .method=peer},
        {.utf8name="gateway", .method=gateway}
    };
    if (napi_define_properties(env, exports, 4, properties) != napi_ok) return NULL;
    return exports;
}
