// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "../../include/user.h"
#define BPF_MAX_STACK_DEPTH 128
char LICENSE[] SEC("license") = "Dual BSD/GPL";

static __always_inline __u16 my_ntohs(__u16 netshort) {
return ((netshort>>8)&0xff) | ((netshort<<8)&0xff00);
}


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024 * 1024);
} rb SEC(".maps");

SEC("tp/syscalls/sys_enter_setgid")
int handle_setgid(struct trace_event_raw_sys_enter *ctx)
{
    struct SetgidEvent *e;
    struct task_struct *task;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if(!e){
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();

    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_SETGID;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));

    //special arguments
    e->setgidArguments.gid = BPF_CORE_READ(ctx, args[0]);

    /* send data to user-space for post-processing */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_setuid")
int handle_setuid(struct trace_event_raw_sys_enter *ctx)
{
    struct SetuidEvent *e;
    struct task_struct *task;
    const struct blaze_symbolize_inlined_fn* inlined;
	const struct blaze_result *result;
	const struct blaze_sym *sym;
    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if(!e){
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();

    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_SETUID;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));
    /* send data to user-space for post-processing */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_setregid")
int handle_setregid(struct trace_event_raw_sys_enter *ctx)
{
    struct SetregidEvent *e;
    struct task_struct *task;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if(!e){
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();

    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_SETREGID;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));

    //special arguments
    e->setregidArguments.setregid_rgid = BPF_CORE_READ(ctx, args[0]);
    e->setregidArguments.setregid_egid = BPF_CORE_READ(ctx, args[1]);

    /* send data to user-space for post-processing */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_setresgid")
int handle_setresgid(struct trace_event_raw_sys_enter *ctx)
{
    struct SetresgidEvent *e;
    struct task_struct *task;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if(!e){
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();

    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_SETRESGID;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));

    //special arguments
    e->setresgidArguments.setresgid_rgid = BPF_CORE_READ(ctx, args[0]);
    e->setresgidArguments.setresgid_egid = BPF_CORE_READ(ctx, args[1]);
    e->setresgidArguments.setresgid_sgid = BPF_CORE_READ(ctx, args[2]);

    /* send data to user-space for post-processing */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_setresuid")
int handle_setresuid(struct trace_event_raw_sys_enter *ctx)
{
    struct SetresuidEvent *e;
    struct task_struct *task;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if(!e){
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();

    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_SETRESUID;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));

    //special arguments
    e->setresuidArguments.setresuid_ruid = BPF_CORE_READ(ctx, args[0]);
    e->setresuidArguments.setresuid_euid = BPF_CORE_READ(ctx, args[1]);
    e->setresuidArguments.setresuid_suid = BPF_CORE_READ(ctx, args[2]);

    /* send data to user-space for post-processing */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_setreuid")
int handle_setreuid(struct trace_event_raw_sys_enter *ctx)
{
    struct SetreuidEvent *e;
    struct task_struct *task;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if(!e){
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();
    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_SETREUID;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));

    //special arguments
    e->setreuidArguments.setreuid_ruid = BPF_CORE_READ(ctx, args[0]);
    e->setreuidArguments.setreuid_euid = BPF_CORE_READ(ctx, args[1]);

    /* send data to user-space for post-processing */
    bpf_ringbuf_submit(e, 0);
    return 0;
}
SEC("tracepoint/net/net_dev_xmit")
int handle_net_net_dev_xmit(struct trace_event_raw_net_dev_xmit *ctx)
{
    struct NetdevxmitEvent *e;
    struct task_struct *task;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if(!e){
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();
    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_NET_DEV_XMIT;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));

	bpf_printk("net_dev_xmit");
	//special arguments
	 struct sk_buff buf;
	  bpf_probe_read_kernel(&buf, sizeof(buf), ctx->skbaddr);
	      unsigned int skb_len = buf.len;
    unsigned int skb_p = buf.protocol;
     unsigned int ihl =1;
    bpf_printk("Packet length: %u\n", skb_len);
    bpf_printk("P: %u\n", my_ntohs(skb_p));
	  // 从buf中获取以太网帧的数据
    struct ethhdr *eth = (struct ethhdr *)(buf.data);
    struct ethhdr eth1,eth2;
     bpf_probe_read_kernel(&eth1, sizeof(eth1), buf.data);
     bpf_probe_read_kernel(&eth2, sizeof(eth2), buf.head);
     skb_p=eth2.h_proto;
      __be16 my_value = eth1.h_proto;
     bpf_printk("macP: %u\n", my_ntohs(my_value));
     bpf_printk("macP2: %u\n", my_ntohs(skb_p));
     // 从buf中获取IP头部
    struct iphdr *ip = (struct iphdr *)(buf.data + sizeof(struct ethhdr));
    struct iphdr ip1,ip2;
    bpf_probe_read_kernel(&ip2, sizeof(ip2), buf.data);
     bpf_probe_read_kernel(&ip1, sizeof(ip1), ip);
     skb_p=ip1.protocol;
     ihl=ip1.ihl;
     bpf_printk("IP: %u\n", skb_p);
     bpf_printk("IP_len: %u\n", ihl);
     skb_p=ip2.protocol;
     ihl=ip2.ihl;
          bpf_printk("IP2: %u\n", skb_p);
     bpf_printk("IP_len2: %u\n", ihl);
     skb_p=ip1.protocol;
    if (skb_p == IPPROTO_TCP) {
        struct tcphdr *tcp = (struct tcphdr *)(buf.data + sizeof(struct ethhdr) + ip1.ihl*4);
        // 访问TCP头部数据
    } else if (skb_p == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr *)(buf.data + sizeof(struct ethhdr) + ip1.ihl*4);
        // 访问UDP头部数据
    }
    if (1==1) {
        struct icmphdr *icmp = (struct icmphdr *)(buf.data + sizeof(struct ethhdr) + ip1.ihl*4);
        // 访问 ICMP 头部数据，例如类型和代码
        struct icmphdr icmp1;
        bpf_probe_read_kernel(&icmp1, sizeof(icmp1), icmp);
        unsigned char type = icmp1.type;
        unsigned char code = icmp1.code;
        bpf_printk("type: %u\n", type);
        char  data1[56];
        char *data = ( char *)(buf.data + sizeof(struct ethhdr) + ip1.ihl*4+8);
        bpf_probe_read_kernel(&data1, 56, data);
bpf_printk("Data: ");
for (int i = 0; i < 56; i++) {
    bpf_printk("%02x ", data1[i]);
}
bpf_printk("\n");
    }
	int flag=10;
	 bpf_printk("len: %d\n", ctx->len);
	e->netdevxmitArguments.skbaddr=ctx->skbaddr;
	e->netdevxmitArguments.len=ctx->len;
	e->netdevxmitArguments.protocol=ip1.protocol;
	/* send data to user-space for post-processing */
	bpf_ringbuf_submit(e, 0);
    return 0;
}
