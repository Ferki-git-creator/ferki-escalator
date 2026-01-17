/* stb_cap.h - v1.0 - Full libcap replacement via syscall - Dominic Tarr/Joe Duffy/Mikko Rantanen */

#ifndef STB_CAP_H
#define STB_CAP_H

#include <stdint.h>
#include <sys/syscall.h>
#include <unistd.h>

struct stb_cap_hdr
{
    uint32_t version;
    int pid;
};

struct stb_cap_data
{
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

#if defined(__x86_64__)
#define STB_SYS_CAPGET 125
#define STB_SYS_CAPSET 126
#elif defined(__i386__)
#define STB_SYS_CAPGET 184
#define STB_SYS_CAPSET 185
#elif defined(__arm__)
#define STB_SYS_CAPGET 184
#define STB_SYS_CAPSET 185
#elif defined(__aarch64__)
#define STB_SYS_CAPGET 90
#define STB_SYS_CAPSET 91
#elif defined(__mips__)
#define STB_SYS_CAPGET 4204
#define STB_SYS_CAPSET 4205
#elif defined(__powerpc__)
#define STB_SYS_CAPGET 183
#define STB_SYS_CAPSET 184
#else
#define STB_SYS_CAPGET 0
#define STB_SYS_CAPSET 0
#endif

#define STB_CAP_VERSION_3 0x20080522

#define STB_CAP_SETUID_IDX 7
#define STB_CAP_SETGID_IDX 6
#define STB_CAP_DAC_OVERRIDE_IDX 1
#define STB_CAP_SYS_ADMIN_IDX 21
#define STB_CAP_SYS_PTRACE_IDX 19
#define STB_CAP_SYS_MODULE_IDX 16
#define STB_CAP_SYS_RAWIO_IDX 17

/* Get process capabilities */
static int stb_cap_get(struct stb_cap_hdr* hdr, struct stb_cap_data* data)
{
    if (STB_SYS_CAPGET == 0) return -1;
    return syscall(STB_SYS_CAPGET, hdr, data);
}

/* Set process capabilities */
static int stb_cap_set(struct stb_cap_hdr* hdr, const struct stb_cap_data* data)
{
    if (STB_SYS_CAPSET == 0) return -1;
    return syscall(STB_SYS_CAPSET, hdr, data);
}

/* Check the presence of a specific capability */
static int stb_has_cap(int cap_idx)
{
    struct stb_cap_hdr hdr;
    struct stb_cap_data data;
    
    if (cap_idx < 0 || cap_idx >= 32) return 0;
    
    hdr.version = STB_CAP_VERSION_3;
    hdr.pid = 0;
    
    if (stb_cap_get(&hdr, &data) != 0) return 0;
    
    return (data.permitted & (1U << cap_idx)) ? 1 : 0;
}

/* Get all capabilities in text form */
static void stb_get_cap_str(uint32_t cap_mask, char* buf, size_t buf_size)
{
    char* cap_names[] = {
        "chown", "dac_override", "dac_read_search", "fowner",
        "fsetid", "kill", "setgid", "setuid", "setpcap",
        "linux_immutable", "net_bind_service", "net_broadcast",
        "net_admin", "net_raw", "ipc_lock", "ipc_owner",
        "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace",
        "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
        "sys_resource", "sys_time", "sys_tty_config", "mknod",
        "lease", "audit_write", "audit_control", "setfcap"
    };
    
    int idx = 0;
    int written = 0;
    buf[0] = '\0';
    
    while (idx < 32)
    {
        if (cap_mask & (1U << idx))
        {
            int name_len = 0;
            char* name_ptr = cap_names[idx];
            
            while (name_ptr[name_len] != '\0') name_len++;
            
            if (written + name_len + 2 < (int)buf_size)
            {
                if (written > 0)
                {
                    buf[written] = ',';
                    written++;
                }
                
                int i = 0;
                while (i < name_len)
                {
                    buf[written + i] = name_ptr[i];
                    i++;
                }
                
                written += name_len;
                buf[written] = '\0';
            }
        }
        idx++;
    }
}

#endif /* STB_CAP_H */