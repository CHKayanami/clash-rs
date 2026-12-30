//! Run the real startup and teardown path in a private network and mount namespace.
use clash_ebpf::{EbpfConfig, EbpfManager, StaticRules};
use std::{env, fs::{self, File}, os::unix::fs::MetadataExt, path::Path, process::Command};

#[tokio::test]
#[ignore = "requires root, unshare, iproute2, writable cgroup2, IPv6 and freshly built BPF bytecode"]
async fn startup_rollback_and_restart() {
    if env::var_os("CLASH_EBPF_TEST_NETNS").is_none() {
        let status = Command::new("unshare")
            .args(["--net", "--mount", "--propagation", "private", "sh", "-ec", r#"
                group=/sys/fs/cgroup/clash-ebpf-manager-$$
                mkdir "$group"
                trap 'rmdir "$group"' EXIT
                export CLASH_EBPF_TEST_GROUP=$(stat -c %i "$group")
                (
                    echo 0 > "$group/cgroup.procs"
                    exec unshare --cgroup --mount --propagation private sh -ec '
                        mount -t sysfs sysfs /sys
                        mount -t cgroup2 none /sys/fs/cgroup
                        test "$(stat -c %i /sys/fs/cgroup)" = "$CLASH_EBPF_TEST_GROUP"
                        mount -t tmpfs tmpfs /run
                        ip link add testlan type dummy
                        ip link set testlan up
                        export CLASH_EBPF_TEST_NETNS=1
                        exec "$1" --ignored --exact startup_rollback_and_restart
                    ' sh "$1"
                )
            "#, "sh"])
            .arg(env::current_exe().unwrap())
            .status().unwrap();
        assert!(status.success());
        return;
    }
    assert_ne!(fs::read_link("/proc/self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap());
    let group = File::open("/sys/fs/cgroup").unwrap();
    assert_eq!(group.metadata().unwrap().ino().to_string(),
        env::var("CLASH_EBPF_TEST_GROUP").unwrap());
    let mut config = EbpfConfig {
        lan_interface: vec!["testlan".into(), "missing_lan".into()],
        wan_interface: None,
        tproxy_port: 12345,
        auto_direct_offload: true,
        routing_mark: None,
        proxy_local: true,
        rules: StaticRules::default(),
    };

    // Fail after attaching the receive path and the first LAN interface.
    let Err(error) = EbpfManager::start(config.clone()).await else {
        panic!("unexpected success with missing interface");
    };
    assert!(error.to_string().contains("missing_lan"), "{error}");
    assert_clean();
    config.lan_interface.pop();
    for default_disabled in ["0", "1"] {
        fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6",
            default_disabled).unwrap();
        let (manager, listener) = EbpfManager::start(config.clone()).await.unwrap();
        assert_eq!(cgroup_links(), 6);
        assert!(listener.udp_socket_v6().is_some());
        assert_eq!(fs::read_to_string("/proc/sys/net/ipv6/conf/dae0/disable_ipv6")
            .unwrap().trim(), "0");
        assert_eq!(fs::read_to_string("/proc/sys/net/ipv6/conf/default/disable_ipv6")
            .unwrap().trim(), default_disabled);
        assert!(Path::new("/sys/class/net/dae0").exists());
        manager.stop().await;
        assert_clean();
    }
}

fn cgroup_links() -> usize {
    fs::read_dir("/proc/self/fdinfo").unwrap().flatten()
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .filter(|info| info.lines().any(|line| line.starts_with("cgroup_id:")))
        .count()
}

fn assert_clean() {
    assert_eq!(cgroup_links(), 0);
    assert!(!Path::new("/sys/class/net/dae0").exists());
    let qdisc = Command::new("tc").args(["qdisc", "show", "dev", "testlan"])
        .output().unwrap();
    assert!(qdisc.status.success());
    assert!(!String::from_utf8_lossy(&qdisc.stdout).contains("clsact"));
}
