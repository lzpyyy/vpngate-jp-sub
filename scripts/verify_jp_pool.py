#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
日本家宽节点自动筛选与 Mihomo 真实测活脚本。

工作流程：
1. 调用同目录下的 build_clash.py，拉取 VPN Gate 最新列表并预筛日本 TCP 候选节点。
2. 拉起临时 Mihomo 实例，为每个候选节点分配独立本地监听端口，并发做两步实测：
   - 连通性与延迟测试：经节点访问 https://1.1.1.1/cdn-cgi/trace（验证 TLS 与数据面畅通）
   - 真实出口 IP 核验：经节点查询 ip-api.com，校验出口国为 JP、剔除机房段与商业 VPN 套娃节点
3. 按「纯净私人家宽 > 次优私人节点 > 未知私人节点 > 筑波公共段备胎」及实测延迟排位。
4. 原子写入最终的 vpngate-jp.yaml（零个人凭据）与 status.json；若本轮无活节点则熔断不覆盖旧文件。
"""
import argparse
import concurrent.futures
import datetime
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

# 已知商业 VPN / 云机房运营商关键字（用于拦截“入站像家宽但出口套商业 VPN”的节点）
COMMERCIAL_VPN_KEYWORDS = (
    "packethub",
    "datacamp",
    "m247",
    "nordvpn",
    "surfshark",
    "expressvpn",
    "proton",
    "mullvad",
    "digitalocean",
    "amazon",
    "aws",
    "google cloud",
    "cloudflare",
    "vultr",
    "linode",
    "ovh",
    "hetzner",
    "choopa",
    "zenlayer",
)


def find_free_ports(count):
    """分配一组当前空闲的本地 TCP 端口。"""
    sockets = []
    ports = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass
    return ports


def extract_proxy_blocks(yaml_text):
    """从 build_clash.py 生成的 YAML 中无损提取每个节点的 (name, block_text)。"""
    lines = yaml_text.splitlines()
    in_proxies = False
    blocks = []
    cur_name = None
    cur_lines = []

    for line in lines:
        if not in_proxies:
            if line.strip() == "proxies:":
                in_proxies = True
            continue

        # 遇到下一个顶层段落时结束 proxies 段
        if line and not line.startswith(" ") and not line.startswith("#"):
            break

        m = re.match(r'^  - name:\s*"([^"]+)"\s*$', line)
        if m:
            if cur_name is not None:
                blocks.append((cur_name, "\n".join(cur_lines)))
            cur_name = m.group(1)
            cur_lines = [line]
        elif cur_name is not None:
            cur_lines.append(line)

    if cur_name is not None:
        blocks.append((cur_name, "\n".join(cur_lines)))

    return blocks


def inject_dialer_proxy(block_text, dialer_name):
    """为单个节点块追加 dialer-proxy 字段（仅用于国内本机经前置代理测活）。"""
    return block_text.rstrip() + '\n    dialer-proxy: "%s"' % dialer_name


def parse_front_proxy(proxy_url):
    """将 http://host:port 或 socks5://host:port 转为 Mihomo proxy 定义块。"""
    parsed = urllib.parse.urlparse(proxy_url)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "socks5"):
        raise ValueError("不支持的 --front-proxy 协议: %s（仅支持 http / socks5）" % scheme)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (1080 if scheme == "socks5" else 7897)
    lines = [
        '  - name: "TEST-FRONT"',
        "    type: %s" % scheme,
        "    server: %s" % host,
        "    port: %d" % port,
    ]
    if parsed.username:
        lines.append('    username: "%s"' % parsed.username)
    if parsed.password:
        lines.append('    password: "%s"' % parsed.password)
    return "\n".join(lines)


def is_commercial_isp(isp, org, as_info):
    """判断实测出口运营商是否命中已知商业 VPN / 机房关键字。"""
    blob = (" ".join([isp or "", org or "", as_info or ""])).lower()
    return any(kw in blob for kw in COMMERCIAL_VPN_KEYWORDS)


def probe_single_node(name, local_port, timeout):
    """通过指定本地监听端口对单个节点执行两步实测（连通+出口核验）。"""
    proxy_url = "http://127.0.0.1:%d" % local_port
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    headers = {"User-Agent": "Mozilla/5.0"}

    # 第 1 步：验证 TLS 与数据面真实畅通，同时测往返延迟
    t0 = time.monotonic()
    try:
        req = urllib.request.Request("https://1.1.1.1/cdn-cgi/trace", headers=headers)
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200 or ("ip=" not in body and "fl=" not in body):
                return {"name": name, "alive": False, "reason": "trace 响应异常"}
    except Exception as e:
        return {"name": name, "alive": False, "reason": "握手或连通失败: %s" % e}

    latency_ms = int((time.monotonic() - t0) * 1000)

    # 第 2 步：经节点实测出口 IP、国家、ISP 与纯净度
    ip_info = None
    try:
        url = (
            "http://ip-api.com/json/"
            "?fields=status,countryCode,regionName,city,isp,org,as,proxy,hosting,query"
        )
        req2 = urllib.request.Request(url, headers=headers)
        with opener.open(req2, timeout=timeout) as resp2:
            data = json.loads(resp2.read().decode("utf-8", errors="replace"))
            if data.get("status") == "success":
                ip_info = data
    except Exception:
        ip_info = None

    is_pubvpn = "pubvpn" in name.lower()

    if ip_info:
        cc = (ip_info.get("countryCode") or "").upper()
        hosting = bool(ip_info.get("hosting"))
        proxy_flag = bool(ip_info.get("proxy"))
        isp = ip_info.get("isp") or ""
        org = ip_info.get("org") or ""
        as_info = ip_info.get("as") or ""
        exit_ip = ip_info.get("query") or ""

        if cc != "JP":
            return {
                "name": name,
                "alive": False,
                "reason": "出口非日本 (%s, %s)" % (cc, isp),
            }

        if not is_pubvpn:
            if hosting:
                return {
                    "name": name,
                    "alive": False,
                    "reason": "出口为机房 IP (%s, %s)" % (exit_ip, isp),
                }
            if is_commercial_isp(isp, org, as_info):
                return {
                    "name": name,
                    "alive": False,
                    "reason": "出口疑似套娃商业 VPN/机房 (%s, %s)" % (exit_ip, isp),
                }
            tier = 0 if not proxy_flag else 1
        else:
            tier = 3

        return {
            "name": name,
            "alive": True,
            "is_pubvpn": is_pubvpn,
            "tier": tier,
            "latency_ms": latency_ms,
            "exit_ip": exit_ip,
            "country": cc,
            "region": ip_info.get("regionName") or "",
            "city": ip_info.get("city") or "",
            "isp": isp,
            "proxy": proxy_flag,
            "hosting": hosting,
        }

    # ip-api 偶发超时时，仍保留已通过 1.1.1.1 实测的节点并放在较低梯队
    return {
        "name": name,
        "alive": True,
        "is_pubvpn": is_pubvpn,
        "tier": 3 if is_pubvpn else 2,
        "latency_ms": latency_ms,
        "exit_ip": "",
        "country": "JP",
        "region": "",
        "city": "",
        "isp": "unknown",
        "proxy": None,
        "hosting": None,
    }


def wait_port_ready(port, timeout_sec=10):
    """等待本地 Mihomo 监听端口就绪。"""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(0.5)
            s.connect(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.2)
        finally:
            s.close()
    return False


def build_final_yaml(verified_items, blocks_by_name):
    """将通过测活的节点组装为纯净的 Mihomo 订阅 YAML（零个人凭据）。"""
    private_names = [x["name"] for x in verified_items if not x["is_pubvpn"]]
    pubvpn_names = [x["name"] for x in verified_items if x["is_pubvpn"]]
    all_names = [x["name"] for x in verified_items]
    proxy_blocks = [blocks_by_name[n] for n in all_names]

    def fmt_list(names):
        return "\n".join('      - "%s"' % n for n in names)

    groups = []
    if private_names:
        groups.append(
            """  - name: "日本纯家宽-优选"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    tolerance: 80
    lazy: false
    proxies:
%s"""
            % fmt_list(private_names)
        )

    if pubvpn_names:
        groups.append(
            """  - name: "日本备胎-公共段"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    tolerance: 80
    lazy: false
    proxies:
%s"""
            % fmt_list(pubvpn_names)
        )

    auto_members = []
    if private_names:
        auto_members.append("日本纯家宽-优选")
    if pubvpn_names:
        auto_members.append("日本备胎-公共段")

    groups.append(
        """  - name: "自动切换"
    type: fallback
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    lazy: false
    proxies:
%s
      - REJECT"""
        % fmt_list(auto_members)
    )

    groups.append(
        """  - name: "节点选择"
    type: select
    proxies:
      - "自动切换"
%s
      - REJECT"""
        % fmt_list(all_names)
    )

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    header = (
        "# 自动生成的纯日本家宽节点池（已实测存活，不含任何个人凭据）\n"
        "# 更新时间: %s | 存活总数: %d（纯家宽: %d, 公共段备胎: %d）\n"
        % (now_utc, len(all_names), len(private_names), len(pubvpn_names))
    )

    yaml_text = (
        header
        + """mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://8.8.8.8/dns-query#节点选择
    - https://1.1.1.1/dns-query#节点选择
  proxy-server-nameserver:
    - 223.5.5.5
    - 8.8.8.8
  default-nameserver:
    - 223.5.5.5

proxies:
%s

proxy-groups:
%s

rules:
  - MATCH,节点选择
"""
        % ("\n".join(proxy_blocks), "\n".join(groups))
    )
    return yaml_text


def atomic_write_utf8(path, content):
    """原子写入 UTF-8 文本文件，避免写入中断损坏订阅。"""
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    tmp_path = "%s.tmp.%d" % (path, os.getpid())
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main():
    ap = argparse.ArgumentParser(description="拉取日本 VPN Gate 节点并用 Mihomo 实测存活")
    ap.add_argument("--mihomo", default=os.environ.get("MIHOMO_BIN", "mihomo"),
                    help="Mihomo 可执行文件路径")
    ap.add_argument("--out", default="vpngate-jp.yaml",
                    help="最终输出订阅 YAML 路径")
    ap.add_argument("--status", default="status.json",
                    help="测活状态报告 JSON 路径")
    ap.add_argument("--top-n", type=int, default=30,
                    help="预筛日本 TCP 候选节点数（默认 30，确保覆盖充足的私人住宅节点）")
    ap.add_argument("--max-pubvpn", type=int, default=3,
                    help="最终订阅中最多保留的筑波公共段备胎数（默认 3）")
    ap.add_argument("--timeout", type=int, default=12,
                    help="单节点探测超时秒数（默认 12）")
    ap.add_argument("--max-workers", type=int, default=8,
                    help="并发测活线程数（默认 8）")
    ap.add_argument("--front-proxy", default=None,
                    help="可选前置代理（如 http://127.0.0.1:7897），国内本地测试时使用；境外 Actions 留空")
    ap.add_argument("--keep-on-empty", action="store_true",
                    help="若本轮实测 0 存活且旧文件已存在，保留旧文件并以退出码 0 结束（适合定时任务）")
    args = ap.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    build_script = os.path.join(script_dir, "build_clash.py")
    if not os.path.exists(build_script):
        print("ERROR: 找不到 %s" % build_script, file=sys.stderr)
        return 1

    tmp_dir = tempfile.mkdtemp(prefix="vpngate_verify_")
    mihomo_proc = None
    try:
        raw_yaml_path = os.path.join(tmp_dir, "raw_jp.yaml")
        cmd = [
            sys.executable,
            build_script,
            "--country", "JP",
            "--tcp-only",
            "--top-n", str(args.top_n),
            "--out", raw_yaml_path,
        ]
        env = os.environ.copy()
        if args.front_proxy:
            env["HTTP_PROXY"] = args.front_proxy
            env["HTTPS_PROXY"] = args.front_proxy

        print("[1/3] 拉取 VPN Gate 日本 TCP 候选节点...", file=sys.stderr)
        res = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stderr_txt = res.stderr.decode("utf-8", errors="replace")
        if res.returncode != 0:
            print("ERROR: build_clash.py 执行失败:\n%s" % stderr_txt, file=sys.stderr)
            if args.keep_on_empty and os.path.exists(args.out):
                print("WARN: 熔断触发，保留已有 %s" % args.out, file=sys.stderr)
                return 0
            return 1

        with open(raw_yaml_path, "r", encoding="utf-8") as f:
            raw_yaml = f.read()

        blocks = extract_proxy_blocks(raw_yaml)
        if not blocks:
            print("ERROR: 未提取到任何候选节点", file=sys.stderr)
            return 0 if (args.keep_on_empty and os.path.exists(args.out)) else 1

        print("[2/3] 共提取 %d 个候选节点，启动 Mihomo 并发实测..." % len(blocks), file=sys.stderr)
        blocks_by_name = dict(blocks)

        # 为每个候选节点分配独立本地监听端口，实现真正的并发测活
        ports = find_free_ports(len(blocks) + 1)
        ctrl_port = ports[0]
        node_ports = list(zip([b[0] for b in blocks], ports[1:]))

        test_proxy_blocks = []
        if args.front_proxy:
            test_proxy_blocks.append(parse_front_proxy(args.front_proxy))
            for _, blk in blocks:
                test_proxy_blocks.append(inject_dialer_proxy(blk, "TEST-FRONT"))
        else:
            for _, blk in blocks:
                test_proxy_blocks.append(blk)

        listeners_yaml = []
        for idx, (n, p) in enumerate(node_ports):
            listeners_yaml.append(
                '  - name: "probe-%d"\n    type: http\n    port: %d\n    listen: 127.0.0.1\n    proxy: "%s"'
                % (idx, p, n)
            )

        test_cfg = (
            "allow-lan: false\n"
            "mode: rule\n"
            "log-level: error\n"
            "ipv6: false\n"
            "external-controller: 127.0.0.1:%d\n\n"
            "listeners:\n%s\n\n"
            "proxies:\n%s\n\n"
            "rules:\n  - MATCH,REJECT\n"
            % (ctrl_port, "\n".join(listeners_yaml), "\n".join(test_proxy_blocks))
        )
        test_cfg_path = os.path.join(tmp_dir, "mihomo_probe.yaml")
        with open(test_cfg_path, "w", encoding="utf-8") as f:
            f.write(test_cfg)

        mihomo_log = os.path.join(tmp_dir, "mihomo.log")
        log_fh = open(mihomo_log, "wb")
        try:
            mihomo_proc = subprocess.Popen(
                [args.mihomo, "-d", tmp_dir, "-f", test_cfg_path],
                stdout=log_fh,
                stderr=subprocess.STDOUT,
            )
        finally:
            log_fh.close()

        if not wait_port_ready(ctrl_port, timeout_sec=10):
            with open(mihomo_log, "r", encoding="utf-8", errors="replace") as lf:
                print("ERROR: Mihomo 启动超时，日志:\n%s" % lf.read(), file=sys.stderr)
            return 0 if (args.keep_on_empty and os.path.exists(args.out)) else 1

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.max_workers) as pool:
            futs = [
                pool.submit(probe_single_node, n, p, args.timeout)
                for (n, p) in node_ports
            ]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())

        alive = [r for r in results if r.get("alive")]
        dead = [r for r in results if not r.get("alive")]

        # 排序：先按梯队（纯家宽0 -> 次优私人1 -> 未知私人2 -> 公共段3），同梯队按延迟升序
        alive.sort(key=lambda x: (x["tier"], x["latency_ms"]))

        private_alive = [x for x in alive if not x["is_pubvpn"]]
        pubvpn_alive = [x for x in alive if x["is_pubvpn"]][: args.max_pubvpn]
        final_items = private_alive + pubvpn_alive

        for item in alive:
            tag = "备胎-公共段" if item["is_pubvpn"] else ("纯净家宽" if item["tier"] == 0 else "私人节点")
            print(
                "  [OK] %-28s | %-6s | %4dms | %-15s | %s"
                % (item["name"], tag, item["latency_ms"], item["exit_ip"] or "-", item["isp"]),
                file=sys.stderr,
            )
        for item in dead:
            print("  [X ] %-28s | %s" % (item["name"], item.get("reason", "")), file=sys.stderr)

        if not final_items:
            print("ERROR: 本轮测活无可用日本节点，触发熔断不覆盖旧文件！", file=sys.stderr)
            return 0 if (args.keep_on_empty and os.path.exists(args.out)) else 1

        print(
            "[3/3] 测活完成：总计 %d 个存活（纯家宽 %d，公共段备胎 %d），写入 %s"
            % (len(final_items), len(private_alive), len(pubvpn_alive), args.out),
            file=sys.stderr,
        )

        final_yaml = build_final_yaml(final_items, blocks_by_name)
        atomic_write_utf8(args.out, final_yaml)

        # 用 Mihomo -t 做最终语法校验，确保交付文件 100% 合法
        chk = subprocess.run(
            [args.mihomo, "-d", tmp_dir, "-t", "-f", args.out],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if chk.returncode != 0:
            print(
                "ERROR: 生成的 %s 未通过 Mihomo 校验:\n%s"
                % (args.out, chk.stdout.decode("utf-8", errors="replace")),
                file=sys.stderr,
            )
            return 1

        status_obj = {
            "updated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "candidates": len(blocks),
            "alive_total": len(final_items),
            "alive_private_jp": len(private_alive),
            "alive_pubvpn_backup": len(pubvpn_alive),
            "nodes": [
                {
                    "name": x["name"],
                    "tier": x["tier"],
                    "is_pubvpn": x["is_pubvpn"],
                    "latency_ms": x["latency_ms"],
                    "exit_ip": x["exit_ip"],
                    "isp": x["isp"],
                    "city": x["city"],
                    "proxy": x["proxy"],
                    "hosting": x["hosting"],
                }
                for x in final_items
            ],
        }
        if args.status:
            atomic_write_utf8(args.status, json.dumps(status_obj, ensure_ascii=False, indent=2) + "\n")

        print(json.dumps({
            "alive_total": len(final_items),
            "alive_private_jp": len(private_alive),
            "alive_pubvpn_backup": len(pubvpn_alive),
            "out": args.out,
        }, ensure_ascii=False))
        return 0
    finally:
        if mihomo_proc is not None and mihomo_proc.poll() is None:
            mihomo_proc.terminate()
            try:
                mihomo_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mihomo_proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
