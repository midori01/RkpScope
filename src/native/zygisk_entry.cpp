#include <string.h>
#include <sys/socket.h>
#include <sys/system_properties.h>
#include <sys/time.h>
#include <unistd.h>

#include "ipc_protocol.hpp"
#include "policy_engine.hpp"
#include "prop_proxy.hpp"
#include "zygisk.hpp"

namespace {

void handle_companion_client(int client_fd) {
    rkp_scope::PolicyRequest req{};
    rkp_scope::PolicyDecision dec{};
    dec.magic = rkp_scope::kIpcMagic;
    dec.mode = static_cast<uint8_t>(rkp_scope::InterceptMode::Unchanged);

    if (!rkp_scope::io::read_all(client_fd, &req, sizeof(req)) ||
        req.magic != rkp_scope::kIpcMagic ||
        req.proc_len == 0 ||
        req.proc_len >= rkp_scope::kMaxProcName) {
        rkp_scope::io::write_all(client_fd, &dec, sizeof(dec));
        return;
    }

    char proc_name[rkp_scope::kMaxProcName] = {0};
    if (!rkp_scope::io::read_all(client_fd, proc_name, req.proc_len)) {
        return;
    }
    proc_name[req.proc_len] = '\0';

    const auto paths = rkp_scope::StatePaths::defaults();
    rkp_scope::RuntimeSnapshot snap{};
    if (rkp_scope::load_runtime_snapshot(paths.runtime_state, &snap)) {
        dec = rkp_scope::evaluate_process(proc_name, paths, snap);
        if (snap.debug) {
            rkp_scope::log_decision(paths.debug_log, proc_name, dec);
        }
    }

    rkp_scope::io::write_all(client_fd, &dec, sizeof(dec));
}

class RkpScopeModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        __system_property_get("ro.product.manufacturer", global_mfr_);
        __system_property_get("ro.product.manufacturer_for_attestation", global_attest_);

        if (!args || !args->nice_name) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        const char *utf = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (!utf) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        char proc_name[rkp_scope::kMaxProcName] = {0};
        rkp_scope::copy_str(proc_name, sizeof(proc_name), utf);
        env_->ReleaseStringUTFChars(args->nice_name, utf);

        int sock = api_->connectCompanion();
        if (sock < 0) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        const struct timeval io_timeout = {2, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &io_timeout, sizeof(io_timeout));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &io_timeout, sizeof(io_timeout));

        rkp_scope::PolicyRequest req{};
        req.magic = rkp_scope::kIpcMagic;
        req.proc_len = static_cast<uint32_t>(strlen(proc_name));
        rkp_scope::PolicyDecision dec{};

        bool ok = rkp_scope::io::write_all(sock, &req, sizeof(req)) &&
                  rkp_scope::io::write_all(sock, proc_name, req.proc_len) &&
                  rkp_scope::io::read_all(sock, &dec, sizeof(dec));
        close(sock);

        if (!ok || dec.magic != rkp_scope::kIpcMagic ||
            dec.mode == static_cast<uint8_t>(rkp_scope::InterceptMode::Unchanged) ||
            dec.prop_mfr[0] == '\0') {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        rkp_scope::configure_overlay(&rkp_scope::detail::g_overlay, dec);
        if (dec.mode == static_cast<uint8_t>(rkp_scope::InterceptMode::BuildFieldsOnly)) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        rkp_scope::install_runtime_hooks(api_);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        rkp_scope::sync_java_build_fields(env_, rkp_scope::detail::g_overlay,
                                          global_mfr_, global_attest_);
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    char global_mfr_[PROP_VALUE_MAX] = {0};
    char global_attest_[PROP_VALUE_MAX] = {0};
};

} // namespace

REGISTER_ZYGISK_MODULE(RkpScopeModule)
REGISTER_ZYGISK_COMPANION(handle_companion_client)
