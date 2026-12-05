"""Sensors, GPUs, ZFS, each disk, disk health, ping and DNS checks and a
container's own network (resources.md "Hardware" and "Disk health",
services.md): only what the machine publishes, never a guessed figure.

    python3 -m unittest discover -s test
"""
import importlib.util
import json
import os
import subprocess
import sys
import unittest

AGENT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analytics-agent")
if "analytics_agent" in sys.modules:
    agent = sys.modules["analytics_agent"]
else:
    spec = importlib.util.spec_from_loader("analytics_agent", importlib.machinery.SourceFileLoader("analytics_agent", AGENT))
    agent = importlib.util.module_from_spec(spec)
    sys.modules["analytics_agent"] = agent
    spec.loader.exec_module(agent)


def tree(files):
    """A reader and a lister over a made-up file system: {path: text}."""
    def reader(path, limit=65536):
        return files.get(path, "")[:limit]

    def lister(path):
        prefix = path.rstrip("/") + "/"
        names = {p[len(prefix):].split("/")[0] for p in files if p.startswith(prefix)}
        if not names:
            raise OSError(path)
        return list(names)
    return reader, lister


def ran(outputs):
    """A run_command that answers each command by its first two words."""
    calls = []

    def run(args, timeout, stdin=None):
        calls.append(args)
        for key, (code, out) in outputs.items():
            if " ".join(args).startswith(key):
                return subprocess.CompletedProcess(args, code, out, "")
        return subprocess.CompletedProcess(args, 1, "", "not found")
    run.calls = calls
    return run


HWMON = {
    "/sys/class/hwmon/hwmon0/name": "k10temp\n",
    "/sys/class/hwmon/hwmon0/temp1_input": "54250\n",
    "/sys/class/hwmon/hwmon0/temp1_label": "Tctl\n",
    "/sys/class/hwmon/hwmon0/temp1_crit": "95000\n",
    "/sys/class/hwmon/hwmon1/name": "nvme\n",
    "/sys/class/hwmon/hwmon1/temp1_input": "41000\n",
    # A sensor that isn't wired up.
    "/sys/class/hwmon/hwmon1/temp2_input": "-273000\n",
    "/sys/class/hwmon/hwmon2/name": "nct6775\n",
    "/sys/class/hwmon/hwmon2/fan1_input": "1180\n",
    "/sys/class/hwmon/hwmon2/fan1_label": "CPU fan\n",
}


class Sensors(unittest.TestCase):
    def test_temperatures_and_fans_are_named_by_chip_and_label(self):
        reader, lister = tree(HWMON)
        temps, fans = agent.hwmon_readings(reader=reader, lister=lister)
        self.assertEqual(temps, [{"name": "k10temp Tctl", "c": 54.2, "crit": 95.0}, {"name": "nvme temp1", "c": 41.0}])
        self.assertEqual(fans, [{"name": "nct6775 CPU fan", "rpm": 1180}])

    def test_a_machine_without_sensors_sends_nothing(self):
        reader, lister = tree({})
        self.assertEqual(agent.hardware_fields(reader, lister, ran({}), lambda name: None), {})


class Gpus(unittest.TestCase):
    def test_nvidia_from_nvidia_smi_with_its_temperature_moved_to_the_sensors(self):
        run = ran({"nvidia-smi": (0, "GeForce RTX 3050 Ti, 23, 312, 4096, 11.4, 52\nTesla T4, [N/A], 0, 15360, [N/A], 40\n")})
        reader, lister = tree({})
        out = agent.hardware_fields(reader, lister, run, lambda name: "/usr/bin/" + name if name == "nvidia-smi" else None)
        self.assertEqual(out["gpus"][0], {"name": "GeForce RTX 3050 Ti", "util_pct": 23.0, "mem_used_mb": 312.0, "mem_total_mb": 4096.0, "power_w": 11.4})
        self.assertNotIn("util_pct", out["gpus"][1])
        self.assertEqual(out["temps"], [{"name": "GeForce RTX 3050 Ti", "c": 52.0}, {"name": "Tesla T4", "c": 40.0}])

    def test_nvidia_smi_not_installed_is_never_run(self):
        run = ran({})
        self.assertEqual(agent.nvidia_gpus(run, lambda name: None), [])
        self.assertEqual(run.calls, [])

    def test_amd_from_its_driver_files(self):
        reader, lister = tree({
            "/sys/class/drm/card0/device/gpu_busy_percent": "17\n",
            "/sys/class/drm/card0/device/product_name": "Radeon 680M\n",
            "/sys/class/drm/card0/device/mem_info_vram_used": str(400 * 1048576),
            "/sys/class/drm/card0/device/mem_info_vram_total": str(512 * 1048576),
            "/sys/class/drm/card0/device/hwmon/hwmon5/power1_average": "8300000",
            # A connector, not a card.
            "/sys/class/drm/card0-HDMI-A-1/status": "connected",
            # Intel: no use figure, so nothing.
            "/sys/class/drm/card1/device/vendor": "0x8086",
        })
        self.assertEqual(agent.amd_gpus(reader=reader, lister=lister),
                         [{"name": "Radeon 680M", "util_pct": 17.0, "mem_used_mb": 400.0, "mem_total_mb": 512.0, "power_w": 8.3}])


class Memory(unittest.TestCase):
    def test_zfs_arc_size(self):
        self.assertEqual(agent.zfs_arc_mb("name type data\nhits 4 100\nsize 4 2147483648\n"), 2048)
        self.assertIsNone(agent.zfs_arc_mb(""))

    def test_cpu_model_on_x86_and_arm(self):
        self.assertEqual(agent.cpu_model("processor\t: 0\nmodel name\t: AMD EPYC Processor\n"), "AMD EPYC Processor")
        self.assertEqual(agent.cpu_model("Hardware\t: BCM2835\nModel\t: Raspberry Pi 4 Model B\n"), "Raspberry Pi 4 Model B")
        self.assertEqual(agent.cpu_model(""), "")


class EachDisk(unittest.TestCase):
    STATS = ("   8       0 sda 100 0 %d 0 50 0 %d 0 0 0 0\n"
             "   8       1 sda1 100 0 999999 0 50 0 999999 0 0 0 0\n"
             "   7       0 loop0 1 0 2048 0 0 0 0 0 0 0 0\n"
             " 259       0 nvme0n1 1 0 %d 0 0 0 %d 0 0 0 0\n")

    def test_rates_per_disk_leave_partitions_and_loops_out(self):
        before = agent.disk_counters_each(self.STATS % (0, 0, 0, 0))
        after = agent.disk_counters_each(self.STATS % (2048 * 60, 4096 * 60, 0, 2048 * 60))
        self.assertEqual(sorted(after), ["nvme0n1", "sda"])
        self.assertEqual(agent.disk_rates(before, after, 60), [
            {"name": "nvme0n1", "read_mbs": 0.0, "write_mbs": 1.0},
            {"name": "sda", "read_mbs": 1.0, "write_mbs": 2.0},
        ])

    def test_a_disk_new_since_the_last_reading_has_no_rate_yet(self):
        self.assertEqual(agent.disk_rates({}, {"sda": (1, 1)}, 60), [])


class DiskHealth(unittest.TestCase):
    def test_smartctl_verdicts_and_wear_and_a_sleeping_disk_skipped(self):
        sata = {"model_name": "WDC WD40", "smart_status": {"passed": True}, "temperature": {"current": 38},
                "power_on_time": {"hours": 21000},
                "ata_smart_attributes": {"table": [{"id": 5, "raw": {"value": 8}}, {"id": 197, "raw": {"value": 0}}]}}
        nvme = {"model_name": "Samsung 980", "smart_status": {"passed": False}, "nvme_smart_health_information_log": {"percentage_used": 97}}
        run = ran({
            "smartctl --scan": (0, json.dumps({"devices": [{"name": "/dev/sda", "type": "sat"}, {"name": "/dev/nvme0", "type": "nvme"}, {"name": "/dev/sdb"}]})),
            "smartctl -d sat": (0, json.dumps(sata)),
            "smartctl -d nvme": (4, json.dumps(nvme)),
            "smartctl -j": (2, "{}"),
        })
        disks = agent.smart_disks(run, lambda name: "/usr/sbin/smartctl")
        self.assertEqual(disks, [
            {"name": "/dev/sda", "model": "WDC WD40", "smart": "passed", "temp_c": 38, "hours": 21000, "reallocated": 8, "pending": 0},
            {"name": "/dev/nvme0", "model": "Samsung 980", "smart": "failed", "wear_pct": 97},
        ])
        self.assertTrue(all("standby" in call for call in run.calls[1:]))

    def test_without_smartctl_nothing_is_run(self):
        run = ran({})
        self.assertEqual(agent.smart_disks(run, lambda name: None), [])
        self.assertEqual(run.calls, [])

    def test_emmc_wear_from_its_own_estimate(self):
        reader, lister = tree({"/sys/block/mmcblk0/device/life_time": "0x02 0x03\n",
                               "/sys/block/mmcblk0/device/pre_eol_info": "0x01\n",
                               "/sys/block/mmcblk0/device/name": "DA4032\n"})
        self.assertEqual(agent.emmc_disks(reader=reader, lister=lister),
                         [{"name": "mmcblk0", "model": "DA4032", "wear_pct": 20, "smart": "passed"}])

    def test_raid_arrays_ok_degraded_and_rebuilding(self):
        mdstat = """Personalities : [raid1] [raid5]
md0 : active raid1 sdb1[1] sda1[0]
      976630464 blocks super 1.2 [2/2] [UU]

md1 : active raid1 sdd1[1](F) sdc1[0]
      976630464 blocks super 1.2 [2/1] [U_]

md2 : active raid5 sde1[0] sdf1[1] sdg1[3]
      1953260544 blocks super 1.2 level 5, 512k chunk [3/2] [UU_]
      [==>..................]  recovery = 12.6% (123/976) finish=80.1min

unused devices: <none>
"""
        self.assertEqual(agent.mdstat_arrays(mdstat), [
            {"name": "md0", "level": "raid1", "devices": 2, "working": 2, "state": "ok"},
            {"name": "md1", "level": "raid1", "devices": 2, "working": 1, "state": "degraded"},
            {"name": "md2", "level": "raid5", "devices": 3, "working": 2, "state": "rebuilding"},
        ])

    def test_zfs_pools_with_their_last_scrub(self):
        run = ran({
            "zpool list": (0, "tank\t4000000000000\t1000000000000\tONLINE\nbackup\t2000000000000\t1900000000000\tDEGRADED\n"),
            "zpool status tank": (0, "  pool: tank\n state: ONLINE\n  scan: scrub repaired 0B in 01:02:03 with 0 errors on Sun Dec  1 01:26:04 2026\n"),
            "zpool status backup": (0, "  pool: backup\n state: DEGRADED\n  scan: none requested\n"),
        })
        pools = agent.zfs_pools(run, lambda name: "/sbin/zpool")
        self.assertEqual(pools[0], {"name": "tank", "health": "online", "size_mb": 3814697, "used_mb": 953674,
                                    "scrub_errors": 0, "scrub_at": "Sun Dec  1 01:26:04 2026"})
        self.assertEqual(pools[1]["health"], "degraded")
        self.assertNotIn("scrub_at", pools[1])

    def test_a_machine_with_nothing_to_say_has_no_report(self):
        reader, lister = tree({})
        self.assertIsNone(agent.disk_health(reader, lister, ran({}), lambda name: None))


class Probes(unittest.TestCase):
    def test_ping_and_dns_entries_and_names_that_could_be_options_refused(self):
        listed = agent.service_list([{"ping": "1.1.1.1"}, {"dns": "example.com.", "server": "9.9.9.9", "name": "resolver"},
                                     {"ping": "-f evil"}, {"dns": "x.com", "server": "--help"}])
        self.assertEqual([(c["type"], c["name"], c["target"]) for c in listed],
                         [("ping", "1.1.1.1", "1.1.1.1"), ("dns", "resolver", "example.com @9.9.9.9")])

    def test_ping_reads_the_average_and_the_loss(self):
        out = ("--- 1.1.1.1 ping statistics ---\n3 packets transmitted, 2 received, 33.3333% packet loss, time 2003ms\n"
               "rtt min/avg/max/mdev = 9.1/11.6/14.0/2.0 ms\n")
        self.assertEqual(agent.check_ping("1.1.1.1", ran({"ping": (1, out)})), (True, "", 12, 33.3))
        lost = "3 packets transmitted, 0 received, 100% packet loss, time 2003ms\n"
        self.assertEqual(agent.check_ping("1.1.1.1", ran({"ping": (1, lost)})), (False, "No answer to 3 pings", None, 100.0))


class ContainerNetwork(unittest.TestCase):
    def test_its_own_namespace_is_read_and_the_hosts_is_not(self):
        dev = "Inter-|\n face |bytes\n  eth0: %d 0 0 0 0 0 0 0 %d 0 0 0 0 0 0 0\n    lo: 5 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n"
        reader, _ = tree({"/cg/cgroup.procs": "4242\n4243\n", "/proc/4242/net/dev": dev % (1048576, 2097152)})
        own = {"/proc/4242/ns/net": "net:[111]", "/proc/1/ns/net": "net:[222]"}
        self.assertEqual(agent.cgroup_net("/cg", reader, own.__getitem__), (1048576, 2097152))
        host = {"/proc/4242/ns/net": "net:[222]", "/proc/1/ns/net": "net:[222]"}
        self.assertIsNone(agent.cgroup_net("/cg", reader, host.__getitem__))

    def test_rates_come_from_two_readings(self):
        reading = {"mem": None, "limit": None, "oom": None, "cpu_us": None}
        out = agent.usage_fields(dict(reading, net=(0, 0)), dict(reading, net=(60 * 1048576, 0)), 60, 2, 4096)
        self.assertEqual((out["net_rx_mbs"], out["net_tx_mbs"]), (1.0, 0.0))


if __name__ == "__main__":
    unittest.main()
