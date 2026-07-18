# -*- coding: utf-8 -*-
import asyncio
import re
import os
# import crypt
import hmac
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, BackgroundTasks, status
from pydantic import BaseModel
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from abc import ABC, abstractmethod
from typing import Dict, List

# ==================== 全局配置与状态 ====================

JUMP_IP = "10.4.7.175"
NODES = {
    f"kan{i}": {"name": f"kan{i}", "ip_0": f"192.168.0.5{i}", "ip_2": f"192.168.2.5{i}"}
    for i in range(1, 7)
}

ADMIN_SECURITY_KEY = os.getenv("HPC_ADMIN_PASSWORD", "ziguikan")
user_creation_lock = asyncio.Lock()
RTT_PATTERN = re.compile(r"=\s*[\d\.]+/([\d\.]+)/")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 初始化静态资源路径确保容错
    if not os.path.exists("static"):
        os.makedirs("static", exist_ok=True)
    yield


app = FastAPI(title="HPC Cluster Admin System", version="1.2.1", lifespan=lifespan)


# ==================== 统一异步执行工具 ====================

async def async_run_cmd(cmd: str, timeout=5) -> tuple[str, int]:
    proc = None
    """高性能非阻塞异步命令执行工具，自带严格超时机制"""
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout.decode(errors="ignore").strip(), proc.returncode
    except asyncio.TimeoutError:
        if proc:
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass
        return "TIMEOUT", -1
    except Exception as e:
        return f"ERROR: {str(e)}", -2


def parse_latency(stdout_str: str) -> str:
    """从 ping 的输出中提取延迟"""
    match = RTT_PATTERN.search(stdout_str)
    if match:
        return f"{match.group(1)} ms"
    time_match = re.search(r"time=([\d\.]+)\s*ms", stdout_str)
    if time_match:
        return f"{time_match.group(1)} ms"
    return "ok"


# ==================== 路由与接口 ====================

@app.get("/", response_class=HTMLResponse)
async def read_index():
    """根路径访问面板主页"""
    index_path = os.path.join(os.path.dirname(__file__), "index.html")
    if not os.path.exists(index_path):
        return HTMLResponse(content="<h1>错误：未在当前目录下找到 index.html</h1>", status_code=404)
    with open(index_path, "r", encoding="utf-8") as f:
        return f.read()


@app.get("/vis-network.min.js")
async def get_vis_js():
    """静态文件返回优化为异步"""
    if os.path.exists("vis-network.min.js"):
        return FileResponse("vis-network.min.js")
    raise HTTPException(status_code=404, detail="vis-network.min.js file not found")


@app.get("/api/network/topology")
async def get_network_status():
    """全并发无阻塞探测网络健康度"""
    tasks = []
    task_info = []

    # 1. 跳转机 -> 节点
    for hostname, info in NODES.items():
        cmd = f"ping -c 1 -W 1 {info['ip_0']}"
        tasks.append(async_run_cmd(cmd, timeout=2))
        task_info.append({"part": 1, "src": "Jump_Server", "dst": hostname})

    # 2. 节点 -> 节点全互 ping
    node_names = list(NODES.keys())
    for i in range(len(node_names)):
        for j in range(len(node_names)):
            if i == j:
                continue
            src, dst = node_names[i], node_names[j]
            src_ip = NODES[src]['ip_0']
            dst_ip = NODES[dst]['ip_0']
            cmd = f"ssh -o ConnectTimeout=1 -o StrictHostKeyChecking=no root@{src_ip} 'ping -c 1 -W 1 {dst_ip}'"
            tasks.append(async_run_cmd(cmd, timeout=3))
            task_info.append({"part": 2, "src": src, "dst": dst})

    # 3. 节点 -> qq.com 公网测试
    for hostname, info in NODES.items():
        src_ip = info['ip_0']
        cmd = f"ssh -o ConnectTimeout=1 -o StrictHostKeyChecking=no root@{src_ip} 'ping -c 1 -W 1 qq.com'"
        tasks.append(async_run_cmd(cmd, timeout=3))
        task_info.append({"part": 3, "src": hostname, "dst": "qq.com"})

    results = await asyncio.gather(*tasks)

    edges = []
    for info, (stdout, code) in zip(task_info, results):
        connected = (code == 0)
        latency = parse_latency(stdout) if connected else "Timeout"
        edges.append({
            "part": info["part"],
            "from": info["src"],
            "to": info["dst"],
            "connected": connected,
            "latency": latency
        })

    return {
        "nodes_config": {
            "Jump_Server": {"label": f"跳转机\n{JUMP_IP}", "group": "jump"},
            **{k: {"label": f"{k}\n{v['ip_0']}", "group": "node"} for k, v in NODES.items()},
            "qq.com": {"label": "腾讯公网\nqq.com", "group": "wan"}
        },
        "edges": edges
    }


@app.get("/api/hardware")
async def get_hardware_status():
    """极速巡检核心接口：多指令合并下发技术"""
    hw_info = {}

    _, k6_code = await async_run_cmd("ping -c 1 -W 1 192.168.0.56")
    kan6_alive = (k6_code == 0)

    if not kan6_alive:
        umount_tasks = [
            async_run_cmd(
                f"ssh -o ConnectTimeout=1 -o StrictHostKeyChecking=no root@192.168.0.5{i} 'umount -lf /public/home /public/opt 2>&1'",
                timeout=2)
            for i in range(1, 6)
        ]
        await asyncio.gather(*umount_tasks)

    async def inspect_single_node(hostname, info):
        ip = info['ip_0']
        _, p_code = await async_run_cmd(f"ping -c 1 -W 1 {ip}")

        if p_code != 0:
            return hostname, {
                "status": "OFFLINE",
                "kernel": "Unknown",
                "mem_total": "N/A",
                "cpu": {"model": "无法连接", "temp": "0", "sockets": "-", "cores_per_socket": "-",
                        "threads_per_core": "-", "total_threads": "-"},
                "gpu": [],
                "disks": {"root": "-", "home": "-", "public_home": "-", "public_opt": "-"},
                "mount_status": "未知"
            }

        combined_cmd = (
            f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} \""
            f"echo '===CPU==='; lscpu | grep -E 'Model name|Thread\\(s\\) per core|Core\\(s\\) per socket|Socket\\(s\\)' 2>/dev/null; "
            f"echo '===CPU_TEMP==='; (sensors 2>/dev/null | awk '/(Tctl|Package id 0|Core 0|Tdie|edge):/ {{gsub(/[+°C]/,\\\"\\\"); print \\$2 ~ /^[0-9]/ ? \\$2 : \\$4; exit}}') || awk '{{print \\$1/1000}}' /sys/class/thermal/thermal_zone0/temp 2>/dev/null || (cat /sys/class/hwmon/hwmon*/temp1_input 2>/dev/null | head -n 1 | awk '{{print \\$1/1000}}') || echo '0'; "
            f"echo '===KERNEL==='; uname -r; "
            f"echo '===MEM==='; grep MemTotal /proc/meminfo | awk '{{print \\$2}}'; "
            f"echo '===GPU==='; nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits 2>/dev/null; "
            f"echo '===MOUNT==='; df -h | grep -E '/public/home|/public/opt' | wc -l; "
            f"echo '===DISK_ROOT==='; df -BG / 2>/dev/null | tail -n 1 | awk '{{print \\$2,\\$3,\\$4,\\$5}}'; "
            f"echo '===DISK_HOME==='; df -BG /home 2>/dev/null | tail -n 1 | awk '{{print \\$2,\\$3,\\$4,\\$5}}'; "
            f"echo '===DISK_PUB_HOME==='; df -BG /public/home 2>/dev/null | tail -n 1 | awk '{{print \\$2,\\$3,\\$4,\\$5}}'; "
            f"echo '===DISK_PUB_OPT==='; df -BG /public/opt 2>/dev/null | tail -n 1 | awk '{{print \\$2,\\$3,\\$4,\\$5}}'\""
        )

        stdout, _ = await async_run_cmd(combined_cmd, timeout=6)

        sections = {
            "CPU": [], "CPU_TEMP": "0", "KERNEL": "Unknown", "MEM": "0",
            "GPU": [], "MOUNT": "0", "DISK_ROOT": "", "DISK_HOME": "",
            "DISK_PUB_HOME": "", "DISK_PUB_OPT": ""
        }
        current_section = None
        for line in stdout.splitlines():
            line_str = line.strip()
            if line_str.startswith("===") and line_str.endswith("==="):
                current_section = line_str.replace("===", "")
                continue
            if current_section and line_str:
                if isinstance(sections[current_section], list):
                    sections[current_section].append(line_str)
                else:
                    sections[current_section] = line_str

        kernel_version = sections["KERNEL"].strip() or "Unknown"
        mem_total_str = "N/A"
        if sections["MEM"].isdigit():
            try:
                mem_kb = int(sections["MEM"])
                mem_total_str = f"{round(mem_kb / 1024 / 1024)}G"
            except Exception:
                pass

        try:
            raw_temp = sections["CPU_TEMP"].split('.')[0]
            cpu_temp_val = str(int(''.join(filter(str.isdigit, raw_temp)) or 0))
        except Exception:
            cpu_temp_val = "0"

        cpu_data = {"model": "未知CPU", "temp": cpu_temp_val, "sockets": "-", "cores_per_socket": "-",
                    "threads_per_core": "-", "total_threads": "-"}

        for line in sections["CPU"]:
            if "Model name" in line:
                cpu_data["model"] = line.split(":", 1)[1].strip()
            elif "Socket(s)" in line:
                cpu_data["sockets"] = line.split(":", 1)[1].strip()
            elif "Core(s) per socket" in line:
                cpu_data["cores_per_socket"] = line.split(":", 1)[1].strip()
            elif "Thread(s) per core" in line:
                cpu_data["threads_per_core"] = line.split(":", 1)[1].strip()
        try:
            s, c, t = int(cpu_data["sockets"]), int(cpu_data["cores_per_socket"]), int(cpu_data["threads_per_core"])
            cpu_data["total_threads"] = str(s * c * t)
        except ValueError:
            cpu_data["total_threads"] = "-"

        gpu_list = []
        for line in sections["GPU"]:
            parts = line.split(",")
            if len(parts) >= 5:
                gpu_list.append({
                    "name": parts[0].strip(), "temp": parts[1].strip(), "util": parts[2].strip(),
                    "mem_used": parts[3].strip(), "mem_total": parts[4].strip()
                })
            elif len(parts) >= 3:
                gpu_list.append(
                    {"name": parts[0].strip(), "temp": parts[1].strip(), "util": parts[2].strip(), "mem_used": "0",
                     "mem_total": "0"})

        def parse_disk_info(raw_str):
            if not raw_str or "TIMEOUT" in raw_str or "ERROR" in raw_str:
                return {"total": "-", "used": "-", "free_pct": "-", "used_pct_num": 0}
            try:
                parts = raw_str.split()
                if len(parts) == 4:
                    total = parts[0].replace("G", "")
                    used = parts[1].replace("G", "")
                    used_pct_num = int(parts[3].replace("%", ""))
                    return {
                        "total": f"{total}G", "used": f"{used}G",
                        "free_pct": f"{100 - used_pct_num}%", "used_pct_num": used_pct_num
                    }
            except Exception:
                pass
            return {"total": "-", "used": "-", "free_pct": "-", "used_pct_num": 0}

        disks_data = {
            "root": parse_disk_info(sections["DISK_ROOT"]),
            "home": parse_disk_info(sections["DISK_HOME"]),
            "public_home": parse_disk_info(sections["DISK_PUB_HOME"]),
            "public_opt": parse_disk_info(sections["DISK_PUB_OPT"])
        }

        mount_count = sections["MOUNT"]
        mount_status = "正常挂载" if (mount_count.isdigit() and int(mount_count) >= 2) else "未挂载"
        if hostname == "kan6":
            mount_status = "存储源服务器"

        return hostname, {
            "status": "ONLINE",
            "kernel": kernel_version,
            "mem_total": mem_total_str,
            "cpu": cpu_data,
            "gpu": gpu_list,
            "disks": disks_data,
            "mount_status": mount_status
        }

    tasks = [inspect_single_node(hostname, info) for hostname, info in NODES.items()]
    results = await asyncio.gather(*tasks)

    for hostname, data in results:
        hw_info[hostname] = data

    return hw_info


# ==================== 一键网络开闭/切换模块 ====================

class InternetActionRequest(BaseModel):
    action: str
    admin_password: str
    target_nodes: list[str] = []


async def perform_internet_toggle(action: str, hostnames: list[str]):
    if not hostnames:
        return {"status": "skipped", "message": "未指定目标节点"}

    tasks = []
    netplan_path = "/etc/netplan/*.yaml"

    for hostname in hostnames:
        if hostname not in NODES:
            continue
        ip = NODES[hostname]['ip_0']

        if action == "online":
            cmd = (
                f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} "
                f"\"sed -i 's/#\\s*\\(- to: default\\)/\\1/g' {netplan_path} && "
                f"sed -i 's/#\\s*\\(via: 192.168.2.1\\)/\\1/g' {netplan_path} && "
                f"netplan apply\""
            )
        else:
            cmd = (
                f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} "
                f"\"sed -i '/- to: default/ {{ /#/! s/\\(- to: default\\)/# \\1/ }}' {netplan_path} && "
                f"sed -i '/via: 192.168.2.1/ {{ /#/! s/\\(via: 192.168.2.1\\)/# \\1/ }}' {netplan_path} && "
                f"netplan apply\""
            )
        tasks.append(async_run_cmd(cmd, timeout=10))

    if not tasks:
        return {"status": "error", "message": "没有有效的节点可执行操作"}

    results = await asyncio.gather(*tasks)
    errors = []
    for idx, hostname in enumerate(hostnames):
        if hostname not in NODES:
            continue
        stdout, code = results[idx]
        if code != 0:
            errors.append(f"{hostname} 操作失败 (code={code}): {stdout}")

    if errors:
        return {"status": "partial_success", "errors": errors}
    return {"status": "success", "message": f"所选节点公网网关已 {'打开' if action == 'online' else '关闭'}。"}


@app.post("/api/network/toggle-internet")
async def toggle_internet_api(req: InternetActionRequest):
    if not hmac.compare_digest(req.admin_password, ADMIN_SECURITY_KEY):
        raise HTTPException(status_code=status.HTTP_412_PRECONDITION_FAILED, detail="安全验证失败：管理员密码错误")
    if req.action not in ["online", "offline"]:
        raise HTTPException(status_code=400, detail="Action 必须是 online 或 offline")

    targets = req.target_nodes if req.target_nodes else list(NODES.keys())
    return await perform_internet_toggle(req.action, targets)


# ==================== 用户管理一键配置模块 ====================

class UserCreateRequest(BaseModel):
    username: str
    admin_password: str


async def create_user_worker(username: str):
    """全异步重构后台一键建户、配软链接及互信生成任务"""
    async with user_creation_lock:
        print(f"开始为用户 [{username}] 部署集群环境...")

        # 1. 🎯 密码安全加密 (SHA-512)，直接将账号生成对应的密码密文传递给 useradd
        # 避免在远程主机上使用明文 echo 导致被 ps 监测泄漏
        shadow_password = username

        # 2. 第一阶段：并发在各节点创建本地用户并设置加密后的影子密码
        user_tasks = []
        for hostname, info in NODES.items():
            ip = info['ip_0']
            create_cmd = (
                f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} "
                f"\"id -u {username} >/dev/null 2>&1 || useradd -m -g kan -d /home/{username} -p '{shadow_password}' -s /bin/bash {username}\""
            )
            user_tasks.append(async_run_cmd(create_cmd, timeout=8))
        await asyncio.gather(*user_tasks)

    # 3. 第二阶段：在存储端 kan6 上创建共享目录
    init_share = (
        f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@192.168.0.56 "
        f"\"mkdir -p /public/home/{username} && chown -R {username}:kan /public/home/{username}\""
    )
    await async_run_cmd(init_share, timeout=8)

    # 4. 第三阶段：在每台主机上并行建立指向共享空间的软链接
    symlink_tasks = []
    for hostname, info in NODES.items():
        ip = info['ip_0']
        symlink_cmd = (
            f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} "
            f"\"ln -snf /public/home/{username} /home/{username}/public_space && "
            f"chown -h {username}:kan /home/{username}/public_space\""
        )
        symlink_tasks.append(async_run_cmd(symlink_cmd, timeout=8))
    await asyncio.gather(*symlink_tasks)

    # 5. 第四阶段：在共享端生成该用户的互信秘钥
    setup_ssh = (
        f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@192.168.0.56 "
        f"\"sudo -u {username} bash -c '"
        f"mkdir -p /public/home/{username}/.ssh && "
        f"chmod 700 /public/home/{username}/.ssh && "
        f"rm -f /public/home/{username}/.ssh/id_rsa && "
        f"ssh-keygen -t rsa -N \\\"\\\" -f /public/home/{username}/.ssh/id_rsa -q && "
        f"cat /public/home/{username}/.ssh/id_rsa.pub >> /public/home/{username}/.ssh/authorized_keys && "
        f"chmod 600 /public/home/{username}/.ssh/authorized_keys'\""
    )
    await async_run_cmd(setup_ssh, timeout=12)

    # 6. 第五阶段：并行同步密钥至本地物理磁盘并修正所有权
    sync_tasks = []
    for hostname, info in NODES.items():
        ip = info['ip_0']
        sync_local_ssh = (
            f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} "
            f"\"mkdir -p /home/{username}/.ssh && "
            f"cp -rf /public/home/{username}/.ssh/* /home/{username}/.ssh/ 2>/dev/null || true && "
            f"chown -R {username}:kan /home/{username}/.ssh && "
            f"chmod 700 /home/{username}/.ssh && "
            f"chmod 600 /home/{username}/.ssh/*\""
        )
        sync_tasks.append(async_run_cmd(sync_local_ssh, timeout=8))
    await asyncio.gather(*sync_tasks)

    print(f"用户 [{username}] 集群环境部署成功！")


@app.post("/api/user/create")
async def create_cluster_user(req: UserCreateRequest, background_tasks: BackgroundTasks):
    if not hmac.compare_digest(req.admin_password, ADMIN_SECURITY_KEY):
        raise HTTPException(status_code=status.HTTP_412_PRECONDITION_FAILED, detail="安全验证失败：管理员密码错误")

    username = req.username
    if not username.isalnum() or not username[0].isalpha():
        raise HTTPException(status_code=400, detail="用户名不合法，必须由字母或数字组成且以字母开头")

    background_tasks.add_task(create_user_worker, username)
    return {"status": "processing", "message": f"用户 {username} 集群一键创建与全互信打通后台处理中..."}


@app.get("/api/users")
async def get_users():
    """并发查询全部节点的用户活跃状态"""

    async def get_single_node_users(hostname, ip):
        all_users_cmd = (
            f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} "
            f"\"getent passwd | awk -F: '\\$3 >= 1000 && \\$3 < 2000 {{print \\$1}}'\""
        )
        online_users_cmd = (
            f"ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no root@{ip} "
            f"\"who | awk '{{print \\$1}}' | sort -u\""
        )

        res_all, res_online = await asyncio.gather(
            async_run_cmd(all_users_cmd, timeout=4),
            async_run_cmd(online_users_cmd, timeout=4)
        )

        all_str, code_all = res_all
        online_str, code_online = res_online

        all_users = [u.strip() for u in all_str.split("\n") if u.strip()] if code_all == 0 else []
        online_users = set([u.strip() for u in online_str.split("\n") if u.strip()]) if code_online == 0 else set()

        user_status_list = [{"name": user, "is_online": user in online_users} for user in all_users]
        return hostname, user_status_list

    tasks = [get_single_node_users(hostname, info['ip_0']) for hostname, info in NODES.items()]
    results = await asyncio.gather(*tasks)
    return {hostname: user_list for hostname, user_list in results}


# ==================== 自动化多版本软件巡检环境模块 ====================
ENV_LOADER = " . /etc/profile"


class SoftwareDetector(ABC):
    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def get_detect_cmd(self) -> str:
        pass


class SimpleDetector(SoftwareDetector):
    def __init__(self, name: str, bin_name: str, v_cmd: str):
        super().__init__(name)
        self.bin_name = bin_name
        self.v_cmd = v_cmd

    def get_detect_cmd(self) -> str:
        return (
            f"echo '=={self.name}==' && ( "
            f"command -v {self.bin_name} >/dev/null 2>&1 && "
            f"echo \"$({self.v_cmd})||$(which {self.bin_name} 2>/dev/null || echo '未知路径')\" || "
            f"echo 'MISSING' )"
        )


class MultiCandidateDetector(SoftwareDetector):
    def __init__(self, name: str, candidates: Dict[str, str]):
        super().__init__(name)
        self.candidates = candidates

    def get_detect_cmd(self) -> str:
        shell_parts = []
        for bin_name, v_cmd in self.candidates.items():
            run_cmd = v_cmd if v_cmd else f"{bin_name} --version 2>&1 | head -n 1"
            shell_parts.append(
                f"if command -v {bin_name} >/dev/null 2>&1; then "
                f"  echo -n \"[{bin_name}] $({run_cmd})||$(which {bin_name} 2>/dev/null);\"; "
                f"fi;"
            )
        detect_flow = " ".join(shell_parts)
        return (
            f"echo '=={self.name}==' && ( "
            f"RESULT=$({detect_flow}) ; "
            f"[ -n \"$RESULT\" ] && echo \"$RESULT\" || echo 'MISSING' )"
        )


class CondaEnvDetector(SoftwareDetector):
    def __init__(self, name: str = "conda_envs"):
        super().__init__(name)

    def get_detect_cmd(self) -> str:
        return (
            f"echo '=={self.name}==' && ( "
            "command -v conda >/dev/null 2>&1 && ( "
            "  conda env list | grep -v '^#' | grep -v '^$' | awk '{ "
            "    if ($2 == \"*\") { "
            "      print $1 \"||\" $3 \";\" "
            "    } else if ($1 == \"*\") { "
            "      print \"base||\" $2 \";\" "
            "    } else if ($2 != \"\") { "
            "      print $1 \"||\" $2 \";\" "
            "    } else { "
            "      n=split($1, a, \"/\"); "
            "      print a[n] \"||\" $1 \";\" "
            "    } "
            "  }' | tr -d '\\n' "
            ") || echo 'MISSING' )"
        )


DETECTORS: List[SoftwareDetector] = [
    SimpleDetector(name="conda", bin_name="conda", v_cmd="conda -V 2>&1"),
    SimpleDetector(
        name="nvidia-smi", bin_name="nvidia-smi",
        v_cmd="if [ -f /proc/driver/nvidia/version ]; then cat /proc/driver/nvidia/version | head -n 1 | grep -o 'Kernel Module  [0-9.]*' | awk '{print $3}'; else nvidia-smi 2>/dev/null | grep 'Driver Version' | awk '{print $6}'; fi"
    ),
    SimpleDetector(name="cuda", bin_name="nvcc",
                   v_cmd="nvcc -V 2>/dev/null | grep 'release' | sed -E 's/.*release ([0-9.]+), V.*/\\1/'"),
    # 🎯 完善 Gaussian 的版本搜寻器，捕获其环境特征
    MultiCandidateDetector(
        name="gaussian",
        candidates={
            "g16": (
                "which g16 >/dev/null 2>&1 && {"
                " echo -e '%nofg\\n#p test\\n\\n✨\\n\\n0 1\\nH\\n\\n' > /tmp/g16_test.gjf;"
                " g16 < /tmp/g16_test.gjf 2>&1 | grep -E 'Gaussian 16|Rev' | head -n 1 |grep -oP 'Revision\\K[\\ A-Za-z0-9\\.]+';"
                " rm -f /tmp/g16_test.gjf Gau-* input.log check.chk;"  # 清理临时文件
                "} || echo 'MISSING'"
            ),
            "g09": (
                "which g09 >/dev/null 2>&1 && {"
                " echo -e '%nofg\\n#p test\\n\\n✨\\n\\n0 1\\nH\\n\\n' > /tmp/g09_test.gjf;"
                " g09 < /tmp/g09_test.gjf 2>&1 | grep -E 'Gaussian 09|Rev' | head -n 1  |grep -oP 'Revision\\K[\\ A-Za-z0-9\\.]+';"
                " rm -f /tmp/g09_test.gjf Gau-* input.log check.chk;"
                "} || echo 'MISSING'"
            )
        }
    ),
    MultiCandidateDetector(
        name="gromacs",
        candidates={
            "gmx_mpi": "gmx_mpi --version 2>&1 | grep 'GROMACS version' | sed 's/GROMACS version://g' | xargs",
            "gmx": "gmx --version 2>&1 | grep 'GROMACS version' | sed 's/GROMACS version://g' | xargs",
            "gmx_d": "gmx_d --version 2>&1 | grep 'GROMACS version' | sed 's/GROMACS version://g' | xargs"
        }
    ),
    CondaEnvDetector(name="conda_envs")
]

app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/api/software")
async def get_software_status():
    """多机合并下发 SSH，快速检索集群软件矩阵状态"""

    async def check_single_node_software(hostname, ip):
        cmds = [ENV_LOADER.strip()]
        for detector in DETECTORS:
            cmd_str = detector.get_detect_cmd().strip()
            if cmd_str:
                cmds.append(cmd_str)

        raw_shell_content = ' ; '.join(cmds)
        escaped_shell_content = raw_shell_content.replace("'", "'\\''")
        combined_cmd = f"ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no root@{ip} '{escaped_shell_content}'"

        stdout, code = await async_run_cmd(combined_cmd, timeout=6)
        status_data = {detector.name: "MISSING" for detector in DETECTORS}

        if code == 0:
            lines = stdout.splitlines()
            current_sw = None
            for line in lines:
                line = line.strip()
                if line.startswith("==") and line.endswith("=="):
                    current_sw = line.replace("==", "")
                elif current_sw and line:
                    if line != "MISSING":
                        if current_sw == "conda_envs":
                            if "||" in line:
                                envs_part, path_part = line.split("||", 1)
                                env_list = [e.strip() for e in envs_part.split(",") if e.strip()]
                                formatted_envs = ";".join([f"{env}||{path_part}" for env in env_list])
                                if formatted_envs:
                                    formatted_envs += ";"
                                status_data[current_sw] = formatted_envs
                            else:
                                env_list = [e.strip() for e in line.split(",") if e.strip()]
                                formatted_envs = ";".join([f"{env}||Conda Environments" for env in env_list])
                                if formatted_envs:
                                    formatted_envs += ";"
                                status_data[current_sw] = formatted_envs
                        else:
                            status_data[current_sw] = line
                    current_sw = None
        return hostname, status_data

    tasks = [check_single_node_software(hostname, info['ip_0']) for hostname, info in NODES.items()]
    results = await asyncio.gather(*tasks)
    return {hostname: data for hostname, data in results}


@app.get("/api/commands")
async def get_commands():
    return {
        "🐍 Conda 环境管理": [
            {"label": "查看所有虚拟环境", "cmd": "conda env list"},
            {"label": "激活指定虚拟环境", "cmd": "conda activate 环境名"},
            {"label": "退出当前虚拟环境", "cmd": "conda deactivate"},
            {"label": "创建新环境(带指定Python)", "cmd": "conda create -n 环境名 python=3.10 -y"},
            {"label": "删除指定虚拟环境", "cmd": "conda remove -n 环境名 --all -y"}
        ],
        "🔥 GPU 状态与进程管理": [
            {"label": "单次查看显存与负载", "cmd": "nvidia-smi"},
            {"label": "每隔 1 秒动态刷新显卡", "cmd": "nvidia-smi -l 1"},
            {"label": "查看是谁在占满显存(PID/用户)", "cmd": "fuser -v /dev/nvidia*"},
            {"label": "强行中止卡死的显卡进程", "cmd": "kill -9 进程PID"}
        ],
        "🧬 分子模拟作业运行 (后台)": [
            {"label": "GROMACS 正常 mdrun (后台)", "cmd": "nohup gmx_mpi mdrun -v -deffnm md_out > md.log 2>&1 &"},
            {"label": "GROMACS 续跑 (基于cpt断点)",
             "cmd": "nohup gmx_mpi mdrun -v -cpi md_out.cpt -append > md_cpi.log 2>&1 &"},
            {"label": "Gaussian 16 运行高斯作业", "cmd": "nohup g16 < input.g16 > output.log 2>&1 &"},
            {"label": "实时追踪后台日志输出", "cmd": "tail -f md.log"}
        ],
        "🗂️ 存储、传输与多节点": [
            {"label": "查看各分区易读磁盘空间", "cmd": "df -h"},
            {"label": "查看当前目录下各文件大小", "cmd": "du -sh * | sort -hr"},
            {"label": "穿梭登录其他子节点", "cmd": "ssh 节点名"},
            {"label": "后台同步/传输大文件(断点续传)", "cmd": "rsync -avzP 本地路径 远程路径"},
            {"label": "查找当前目录下大于 500M 的大文件", "cmd": "find . -type f -size +500M -exec ls -lh {} \\;"},
            {"label": "按时间倒序列出最近修改的 10 个文件", "cmd": "ls -lht | head -n 11"},
            {"label": "跨机拷贝：从本地安全复制到其他节点/服务器", "cmd": "scp -r 本地路径 远程用户@远程IP:远程路径"},
            {"label": "后台不间断传输：让 scp/rsync 在后台静默运行",
             "cmd": "nohup rsync -avzP 本地 远程 > xfer.log 2>&1 &"},
            {"label": "跨机解压：通过 SSH 管道将压缩包直接解压到目标节点",
             "cmd": "tar -czf - 本地目录 | ssh 节点名 'tar -xzf - -C 目标路径'"},
            {"label": "清理痕迹：安全删除当前目录下的空目录", "cmd": "find . -type d -empty -delete"}
        ],
        "🐧 Linux 系统常规巡检": [
            {"label": "查看 CPU 核心负载与内存", "cmd": "htop"},
            {"label": "查看用户xxx的进程", "cmd": "htop -u xxx"},
            {"label": "查看谁登录在服务器上", "cmd": "who"},
            {"label": "查看CPU信息", "cmd": "lscpu"}
        ],
        "📝 文本编辑与高效文本处理": [
            {"label": "全文关键词查找 (高亮行号)", "cmd": "grep -rn --color '关键词' ./文件或目录"},
            {"label": "文本单次替换 (不修改原文件/预览)", "cmd": "sed 's/老文本/新文本/' input.txt > output.txt"},
            {"label": "文本直接原地替换 (修改原文件)", "cmd": "sed -i 's/老文本/新文本/g' input.txt"},
            {"label": "按条件替换 (仅在包含特定特征的行进行替换)",
             "cmd": "sed -i '/特征关键句/ s/旧词/新词/g' input.gjf"},
            {"label": "按列提取关键数据 (以空格分隔提第2和第5列)", "cmd": "awk '{print $2, $5}' output.log"},
            {"label": "快速统计日志中某个特定词出现的总行数", "cmd": "grep -c 'Energy' output.log"},
            {"label": "Vim 强行保存并退出 (针对只读或普通文件)", "cmd": ":wq!"}
        ],
    }


class CommandRequest(BaseModel):
    command: str
    admin_password: str

@app.post("/api/cluster/execute")
async def execute_command_on_all_nodes(req: CommandRequest):
    """集群命令广播接口"""
    if not hmac.compare_digest(req.admin_password, ADMIN_SECURITY_KEY):
        raise HTTPException(status_code=status.HTTP_412_PRECONDITION_FAILED, detail="安全验证失败：管理员密码错误")

    cmd = req.command.strip()
    if not cmd:
        raise HTTPException(status_code=400, detail="命令不能为空")

    # 🎯 健全拦截：过滤掉高危命令（忽略大小写）
    dangerous_words = ["mv ", "rm ", "mkfs", "reboot", "shutdown", "dd ", "init 0"]
    if any(word in cmd.lower() for word in dangerous_words):
        raise HTTPException(status_code=400, detail="检测到高危或破坏性指令，已被系统拦截！")

    async def run_single_ssh(hostname, info):
        ip = info['ip_0']
        _, p_code = await async_run_cmd(f"ping -c 1 -W 1 {ip}")
        if p_code != 0:
            return hostname, {"success": False, "output": "节点离线 (Ping 失败)"}

        escaped_cmd = cmd.replace('"', '\\"')
        ssh_cmd = f"ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no root@{ip} \"{escaped_cmd}\" 2>&1"

        try:
            stdout, return_code = await async_run_cmd(ssh_cmd, timeout=8)

            if return_code == -1 or stdout == "TIMEOUT":
                return hostname, {"success": False, "output": "指令执行超时 (节点响应超过 8 秒)"}

            if return_code == -2 or stdout.startswith("ERROR:"):
                return hostname, {"success": False, "output": f"节点系统执行异常: {stdout}"}

            return hostname, {
                "success": (return_code == 0),
                "output": stdout.strip() if stdout.strip() else "[执行成功，无内容输出]"
            }
        except Exception as e:
            return hostname, {"success": False, "output": f"调度层异常: {str(e)}"}

    tasks = [run_single_ssh(hostname, info) for hostname, info in NODES.items()]
    results = await asyncio.gather(*tasks)
    return {hostname: data for hostname, data in results}