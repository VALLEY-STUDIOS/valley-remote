#include <errno.h>
#include <fcntl.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DEFAULT_STATE "/var/lib/valley/pam/users.json"
#define DEFAULT_HELPER "/usr/local/libexec/valley-pam-check"
#define MAX_PASSWORD 4096

static const char *option_value(int argc, const char **argv, const char *prefix) {
    size_t len = strlen(prefix);
    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], prefix, len) == 0) {
            return argv[i] + len;
        }
    }
    return NULL;
}

static int verify_with_helper(const char *helper, const char *state,
                              const char *user, const char *password) {
    int input[2];
    if (pipe(input) != 0) {
        return PAM_AUTH_ERR;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(input[0]);
        close(input[1]);
        return PAM_AUTH_ERR;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        dup2(input[0], STDIN_FILENO);
        close(input[0]);
        close(input[1]);
        execl(helper, helper, "pam-check", "--user", user,
              "--state-file", state, (char *)NULL);
        _exit(127);
    }

    close(input[0]);
    size_t length = strlen(password);
    if (length > MAX_PASSWORD) {
        close(input[1]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return PAM_AUTH_ERR;
    }
    size_t written = 0;
    while (written < length) {
        ssize_t result = write(input[1], password + written, length - written);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        written += (size_t)result;
    }
    if (written == length) {
        ssize_t newline = write(input[1], "\n", 1);
        (void)newline;
    }
    close(input[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return PAM_SUCCESS;
    }
    return PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc,
                                   const char **argv) {
    (void)flags;
    const char *user = NULL;
    const char *password = NULL;
    int result = pam_get_user(pamh, &user, NULL);
    if (result != PAM_SUCCESS || user == NULL || *user == '\0') {
        return PAM_AUTH_ERR;
    }
    result = pam_get_authtok(pamh, PAM_AUTHTOK, &password, NULL);
    if (result != PAM_SUCCESS || password == NULL) {
        return PAM_AUTH_ERR;
    }
    const char *state = option_value(argc, argv, "state=");
    const char *helper = option_value(argc, argv, "helper=");
    return verify_with_helper(helper ? helper : DEFAULT_HELPER,
                              state ? state : DEFAULT_STATE, user, password);
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc,
                              const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc,
                                const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc,
                                   const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc,
                                    const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
