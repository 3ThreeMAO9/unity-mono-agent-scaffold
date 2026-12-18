/* Windows x64 build of the owned synthetic host.
 * Only platform glue differs from owned_host.c: no core-dump rlimit, no alarm(),
 * and the nonce symbol is explicitly exported so Frida can read it. */
#include <mono/jit/jit.h>
#include <mono/metadata/assembly.h>
#include <mono/metadata/mono-config.h>
#include <mono/metadata/object.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
__declspec(dllexport) char demo_probe_nonce[65];
#else
__attribute__((visibility("default"))) char demo_probe_nonce[65];
#endif

/* Upstream Mono 6.12 does not export the *_v2 GC-handle API that Unity Mono
 * provides. Reproduce its semantics on top of the public uint32 handle API:
 * Unity's MonoGCHandle is void* carrying the numeric handle value. */
static MonoGCHandle win_gchandle_new(MonoObject *obj, mono_bool pinned) {
    return (MonoGCHandle)(uintptr_t)mono_gchandle_new(obj, pinned);
}
static MonoObject *win_gchandle_target(MonoGCHandle h) {
    return mono_gchandle_get_target((uint32_t)(uintptr_t)h);
}
static void win_gchandle_free(MonoGCHandle h) {
    mono_gchandle_free((uint32_t)(uintptr_t)h);
}
#define mono_gchandle_new_v2        win_gchandle_new
#define mono_gchandle_get_target_v2 win_gchandle_target
#define mono_gchandle_free_v2       win_gchandle_free

static MonoObject *invoke_checked(MonoMethod *method, MonoObject *instance, void **args) {
    MonoObject *exception = NULL;
    if (method == NULL) {
        fprintf(stderr, "owned-host-missing-method\n");
        exit(3);
    }
    MonoObject *result = mono_runtime_invoke(method, instance, args, &exception);
    if (exception != NULL) {
        fprintf(stderr, "owned-host-managed-exception\n");
        exit(4);
    }
    return result;
}

int main(int argc, char **argv) {
    if (argc != 5 || strlen(argv[4]) != 64) {
        fprintf(stderr, "usage: owned-host <mono-lib> <mono-etc> <LabFixtures.dll> <64-hex-nonce>\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    memcpy(demo_probe_nonce, argv[4], 65);

    mono_set_dirs(argv[1], argv[2]);
    mono_config_parse(NULL);
    MonoDomain *domain = mono_jit_init_version("v3-owned-fixture-host", "v4.0.30319");
    if (domain == NULL) return 5;
    MonoAssembly *assembly = mono_domain_assembly_open(domain, argv[3]);
    if (assembly == NULL) return 6;
    MonoImage *image = mono_assembly_get_image(assembly);
    MonoClass *host_cls = mono_class_from_name(image, "", "OwnedFixtureHost");
    MonoClass *ctx_cls = mono_class_from_name(image, "UnityEngine", "UnitySynchronizationContext");
    if (host_cls == NULL || ctx_cls == NULL) return 7;

    MonoMethod *init_fn = mono_class_get_method_from_name(host_cls, "Initialize", 0);
    MonoMethod *pump_fn = mono_class_get_method_from_name(ctx_cls, "ExecuteTasks", 0);
    MonoMethod *mutate_fn = mono_class_get_method_from_name(host_cls, "ApplyMutation", 1);
    MonoMethod *truth_fn = mono_class_get_method_from_name(host_cls, "ReadTruthJson", 0);

    invoke_checked(init_fn, NULL, NULL);
    printf("{\"kind\":\"ready\",\"nonce\":\"%s\",\"domain_id\":%d}\n", demo_probe_nonce, mono_domain_get_id(domain));

    char line[256];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (strcmp(line, "quit") == 0) {
            break;
        } else if (strcmp(line, "tick") == 0) {
            invoke_checked(pump_fn, NULL, NULL);
            printf("{\"kind\":\"tick_done\"}\n");
        } else if (strcmp(line, "truth") == 0) {
            MonoObject *res = invoke_checked(truth_fn, NULL, NULL);
            MonoGCHandle h = mono_gchandle_new_v2(res, 0);
            char *utf8 = mono_string_to_utf8((MonoString *)mono_gchandle_get_target_v2(h));
            printf("{\"kind\":\"truth\",\"data\":%s}\n", utf8 != NULL ? utf8 : "null");
            if (utf8 != NULL) mono_free(utf8);
            mono_gchandle_free_v2(h);
        } else if (strncmp(line, "mutate ", 7) == 0) {
            MonoString *arg = mono_string_new(domain, line + 7);
            MonoGCHandle h = mono_gchandle_new_v2((MonoObject *)arg, 0);
            void *margs[1] = { mono_gchandle_get_target_v2(h) };
            invoke_checked(mutate_fn, NULL, margs);
            mono_gchandle_free_v2(h);
            printf("{\"kind\":\"mutated\",\"mutation\":\"%s\"}\n", line + 7);
        } else {
            fprintf(stderr, "unknown command: %s\n", line);
            return 8;
        }
    }

    mono_jit_cleanup(domain);
    printf("{\"kind\":\"stopped\"}\n");
    return 0;
}
