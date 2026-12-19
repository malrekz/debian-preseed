// Source-only candidate: one-shot signal broker method implementation.
// The system-bus service, confinement and btop client are NOT deployed.
// This is not a standalone executable or an authorization agent.
#include "process_signal.hpp"

#include <gio/gio.h>
#include <gio/gunixfdlist.h>
#include <memory>
#include <string>

namespace labwc::btop_candidate {
namespace {

constexpr char action_id[] = "org.labwc.btop.signal-process";
constexpr char authority_name[] = "org.freedesktop.PolicyKit1";
constexpr char authority_path[] = "/org/freedesktop/PolicyKit1/Authority";
constexpr char authority_interface[] = "org.freedesktop.PolicyKit1.Authority";

// All handlers and callbacks must run on the service's single GLib main
// context. One outstanding request globally bounds descriptors, auth prompts
// and work. An accepted request owns its pidfd until exactly one reply.
bool busy = false;

struct Pending {
    GDBusMethodInvocation* invocation;
    GDBusConnection* bus;
    GCancellable* cancel = g_cancellable_new();
    UniqueFd target;
    pid_t pid;
    int signal;
    std::string sender;
    std::string cancellation_id;
    guint watch = 0;
    guint timeout = 0;
    bool cancelled = false;

    Pending(GDBusMethodInvocation* call, UniqueFd&& fd, pid_t target_pid,
            int target_signal, const char* peer)
        : invocation(call),
          bus(G_DBUS_CONNECTION(g_object_ref(
              g_dbus_method_invocation_get_connection(call)))),
          target(std::move(fd)), pid(target_pid), signal(target_signal), sender(peer) {
        gchar* id = g_uuid_string_random();
        cancellation_id = id;
        g_free(id);
    }

    ~Pending() {
        if (watch) g_bus_unwatch_name(watch);
        if (timeout) g_source_remove(timeout);
        g_object_unref(cancel);
        g_object_unref(bus);
        busy = false;
    }

    void abort() {
        if (cancelled) return;
        cancelled = true;
        // Cancel the PolicyKit server operation as well as our local call.
        g_dbus_connection_call(bus, authority_name, authority_path,
            authority_interface, "CancelCheckAuthorization",
            g_variant_new("(s)", cancellation_id.c_str()), nullptr,
            G_DBUS_CALL_FLAGS_NONE, 2000, nullptr, nullptr, nullptr);
        g_cancellable_cancel(cancel);
    }

    void reply(const char* code) {
        // Only fixed outcome strings leave the privileged service.
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(s)", code));
        invocation = nullptr;
    }
};

void rejected(GDBusMethodInvocation* invocation, const char* result) {
    g_dbus_method_invocation_return_value(invocation, g_variant_new("(s)", result));
}

void vanished(GDBusConnection*, const gchar*, gpointer data) {
    static_cast<Pending*>(data)->abort();
}

gboolean expired(gpointer data) {
    auto* pending = static_cast<Pending*>(data);
    pending->timeout = 0;
    pending->abort();
    return G_SOURCE_REMOVE;
}

void authorized(GObject* object, GAsyncResult* result, gpointer data) {
    std::unique_ptr<Pending> pending(static_cast<Pending*>(data));
    GError* error = nullptr;
    GVariant* response = g_dbus_connection_call_finish(
        G_DBUS_CONNECTION(object), result, &error);
    if (!response) {
        if (error) g_error_free(error);
        pending->reply(pending->cancelled ? "cancelled" : "authorization-failed");
        return;
    }
    gboolean allowed = FALSE, challenge = FALSE;
    GVariant* details = nullptr;
    g_variant_get(response, "((bb@a{ss}))", &allowed, &challenge, &details);
    g_variant_unref(details);
    g_variant_unref(response);
    if (pending->cancelled || g_cancellable_is_cancelled(pending->cancel)) {
        pending->reply("cancelled");
        return;
    }
    if (!allowed) {
        pending->reply("not-authorized");
        return;
    }

    // The fd admitted before authorization is still owned here. Never reopen
    // the numeric PID, change the signal, or retry a potentially completed
    // effect. A vanished process cannot transfer authority to its replacement.
    if (pidfd_identity(pending->target.get()) != pending->pid ||
        !pidfd_alive(pending->target.get())) {
        pending->reply("target-gone");
        return;
    }
    switch (send_pinned_signal(pending->target.get(), pending->signal)) {
    case SignalOutcome::delivered: pending->reply("delivered"); break;
    case SignalOutcome::gone: pending->reply("target-gone"); break;
    case SignalOutcome::permission_required:
    case SignalOutcome::failed: pending->reply("signal-failed"); break;
    }
}

} // namespace

// Called by the dedicated system-bus method dispatcher only. Exact method:
// SignalProcess(h pidfd, i signal) -> (s outcome).
// No PID, command, executable path, claimed UID or caller-selected action ID.
void handle_signal_process(GDBusMethodInvocation* invocation) {
    const char* sender = g_dbus_method_invocation_get_sender(invocation);
    auto* bus = g_dbus_method_invocation_get_connection(invocation);
    GVariant* args = g_dbus_method_invocation_get_parameters(invocation);
    if (!sender || !g_dbus_is_unique_name(sender) ||
        !g_dbus_connection_get_unique_name(bus) ||
        !g_variant_is_of_type(args, G_VARIANT_TYPE("(hi)"))) {
        rejected(invocation, "invalid-request");
        return;
    }
    if (busy) {
        rejected(invocation, "busy");
        return;
    }
    gint32 index = -1, signal = 0;
    g_variant_get(args, "(hi)", &index, &signal);
    auto* list = g_dbus_message_get_unix_fd_list(
        g_dbus_method_invocation_get_message(invocation));
    if (index != 0 || !list || g_unix_fd_list_get_length(list) != 1 ||
        !privileged_signal_allowed(signal)) {
        rejected(invocation, "invalid-request");
        return;
    }
    GError* error = nullptr;
    UniqueFd target(g_unix_fd_list_get(list, index, &error));
    if (error) g_error_free(error);
    const auto pid = admit_received_target(target.get(), signal);
    if (!pid) {
        rejected(invocation, "invalid-target");
        return;
    }

    auto pending = std::make_unique<Pending>(invocation, std::move(target),
                                            *pid, signal, sender);
    busy = true;
    pending->watch = g_bus_watch_name_on_connection(bus, sender,
        G_BUS_NAME_WATCHER_FLAGS_NONE, nullptr, vanished, pending.get(), nullptr);
    pending->timeout = g_timeout_add_seconds(55, expired, pending.get());

    // The subject is the authenticated, unique system-bus sender, not the
    // broker, a user-supplied PID or a claimed UID. The authentication agent
    // presents the specific action and the broker-derived numeric target.
    GVariantBuilder subject, details;
    g_variant_builder_init(&subject, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&subject, "{sv}", "name", g_variant_new_string(sender));
    g_variant_builder_init(&details, G_VARIANT_TYPE("a{ss}"));
    const std::string pid_text = std::to_string(*pid);
    const std::string signal_text = std::to_string(signal);
    g_variant_builder_add(&details, "{ss}", "target_pid", pid_text.c_str());
    g_variant_builder_add(&details, "{ss}", "target_signal", signal_text.c_str());
    const std::string prompt = "Authenticate to send signal " + signal_text +
                               " to process " + pid_text;
    g_variant_builder_add(&details, "{ss}", "polkit.message", prompt.c_str());

    GVariant* parameters = g_variant_new("((s@a{sv})s@a{ss}us)",
        "system-bus-name", g_variant_builder_end(&subject), action_id,
        g_variant_builder_end(&details), 1u, pending->cancellation_id.c_str());
    auto* call = pending.release();
    g_dbus_connection_call(bus, authority_name, authority_path,
        authority_interface, "CheckAuthorization", parameters,
        G_VARIANT_TYPE("((bba{ss}))"), G_DBUS_CALL_FLAGS_NONE, 60000,
        call->cancel, authorized, call);
}

} // namespace labwc::btop_candidate
