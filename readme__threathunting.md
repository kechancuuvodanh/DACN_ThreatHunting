# DACN_ThreatHunting

Hệ thống săn tìm mối đe dọa (Threat Hunting) và ứng phó sự cố tự động có kiểm soát dựa trên dữ liệu **Wazuh + Sysmon**. Hệ thống thu thập log hành vi từ các máy trạm Windows, nối chuỗi sự kiện thành hồ sơ điều tra (`CASE-*`), hỗ trợ phân tích bằng AI chạy nội bộ và thực thi cô lập hai lớp (Wazuh Active Response + `iptables`) có rào chắn bảo vệ tài khoản `Admin`/`SYSTEM`.

Tài liệu này hướng dẫn đầy đủ cách chuẩn bị môi trường ảo hóa, dựng đủ 4 máy trong mô hình lab và triển khai lại hệ thống từ đầu.

---

## 1. Yêu cầu môi trường & Mô hình mạng

### Cấu hình máy vật lý (Host) tối thiểu

* **CPU:** 4 core / 8 thread trở lên (bật ảo hóa Intel VT-x / AMD-V)
* **RAM:** Tối thiểu **16 GB** (khuyến nghị 24–32 GB nếu bật đồng thời cả 4 máy ảo)
* **Ổ cứng trống:** ~80–100 GB SSD
* **Phần mềm ảo hóa:** VMware Workstation / VMware Fusion / VirtualBox

### Danh sách 4 máy ảo cần dựng

Hệ thống mô phỏng 2 phân vùng mạng: **LAN nội bộ (`192.168.164.0/24`)** và **vùng Remote (`192.168.64.0/24`)**. Nếu dùng dải IP khác trong lab của bạn, chỉ cần thay tương ứng trong `ossec.conf` và `config/settings.py`.

| STT | Tên máy | Hệ điều hành | Cấu hình tối thiểu | IP mẫu | Vai trò |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `wazuh-server` | Ubuntu Server 22.04 LTS | 2 vCPU, 4–6 GB RAM, 40 GB | `192.168.164.137` | Chạy Wazuh Manager, Wazuh Indexer và REST API |
| 2 | `kali-soc` | Kali Linux (hoặc Ubuntu) | 2 vCPU, 2–4 GB RAM, 30 GB | `192.168.164.138` | Chạy mã nguồn dự án, Web SOC (`:8080`), `iptables` |
| 3 | `Win10` | Windows 10 Pro | 2 vCPU, 2–4 GB RAM, 30 GB | `192.168.164.150` | Máy trạm vùng LAN nội bộ (Agent `001`, tài khoản `Admin`) |
| 4 | `Remote-PC-002` | Windows 10 Pro | 2 vCPU, 2–4 GB RAM, 30 GB | `192.168.64.130` | Máy trạm vùng từ xa (Agent `002`, tài khoản `TTT`) |

### Yêu cầu kết nối mạng & Cổng (Ports)

Đảm bảo các máy ảo định tuyến được tới nhau (trên VMware có thể dùng 1 VMnet NAT cho LAN và 1 VMnet khác có định tuyến, hoặc đặt chung 1 subnet rồi khai báo phân loại vùng mạng trong `config/settings.py`):

* `Win10` & `Remote-PC-002` -> `wazuh-server`: mở **1514/TCP** (gửi log & nhận Active Response), **1515/TCP** (đăng ký Agent).
* `kali-soc` -> `wazuh-server`: mở **9200/TCP** (truy vấn Wazuh Indexer), **55000/TCP** (gọi Wazuh REST API).
* `Win10` & `Remote-PC-002` -> `kali-soc`: mở **8080/TCP** (dùng để kiểm chứng tường lửa `iptables` chặn/mở kết nối).
* `kali-soc` -> máy chạy AI nội bộ: mở **11434/TCP** (Ollama), chỉ cho phép IP của Kali. Không cần Internet để phân tích AI.

> **Quan trọng về thời gian:** Đồng bộ cùng múi giờ (ví dụ `Asia/Ho_Chi_Minh`, UTC+7) trên cả 4 máy để cơ chế so sánh mốc thời gian mở khóa (`restored_at`) và tái ứng phó hoạt động chính xác.

---

## 2. Bước 1 — Dựng máy chủ Wazuh (`wazuh-server`)

Thực hiện trên máy ảo **Ubuntu Server (`192.168.164.137`)**:

### 2.1. Cài đặt Wazuh All-in-One (Manager + Indexer + Dashboard)

Tải và chạy script cài đặt chính thức của Wazuh 4.x (xem phiên bản mới nhất tại tài liệu Quickstart của Wazuh):

```bash
# Thay 4.x bằng phiên bản cụ thể đang phát hành (ví dụ 4.9)
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

Sau khi cài xong, lưu lại thông tin đăng nhập in ra ở cuối màn hình (hoặc giải nén xem lại trong `wazuh-install-files.tar`):
* Tài khoản **Wazuh Indexer** (cổng `9200`, thường là `admin`)
* Tài khoản **Wazuh API** (cổng `55000`, mặc định `wazuh-wui` hoặc `wazuh`)

### 2.2. Kiểm tra dịch vụ và mở cổng tường lửa (nếu bật UFW)

```bash
sudo systemctl status wazuh-manager wazuh-indexer --no-pager

# Nếu bật ufw trên Ubuntu:
sudo ufw allow 1514/tcp
sudo ufw allow 1515/tcp
sudo ufw allow 9200/tcp
sudo ufw allow 55000/tcp
```

Kiểm tra nhanh Indexer và API đã lắng nghe:

```bash
ss -tlnp | grep -E "1514|1515|9200|55000"
```

---

## 3. Bước 2 — Dựng 2 máy trạm Windows 10 (`Win10` & `Remote-PC-002`)

Thực hiện toàn bộ các mục dưới đây trên **cả 2 máy Windows 10** bằng **PowerShell (Run as Administrator)**.

### 3.1. Chuẩn bị tài khoản phân quyền để kiểm thử

* Trên máy **`Win10`**: dùng tài khoản quản trị cục bộ `Admin` (thuộc nhóm `Administrators`) để kiểm chứng cơ chế Guardrail không tự khóa quản trị viên.
* Trên máy **`Remote-PC-002`**: tạo thêm một tài khoản người dùng thường (`TTT`) không có quyền Admin để kiểm chứng cơ chế tự động khóa/mở khóa:

```powershell
net user TTT "MatKhauLab@123" /add
net user TTT | findstr /i "Account active"
```

### 3.2. Cài đặt Sysmon (Event ID 1, 11, 13 và khuyến nghị ID 3)

1. Tải **Sysinternals Sysmon** từ Microsoft và giải nén vào `C:\Sysmon\` (chứa `Sysmon64.exe`).
2. Tạo file cấu hình `C:\Sysmon\sysmonconfig.xml`:

```powershell
New-Item -ItemType Directory -Path "C:\Sysmon" -Force | Out-Null

@'
<Sysmon schemaversion="4.90">
  <HashAlgorithms>SHA256</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude">
      <Image condition="end with">wazuh-agent.exe</Image>
    </ProcessCreate>
    <NetworkConnect onmatch="include">
      <Image condition="end with">powershell.exe</Image>
      <Image condition="end with">cmd.exe</Image>
      <Image condition="end with">wmic.exe</Image>
      <Image condition="end with">mshta.exe</Image>
      <Image condition="end with">rundll32.exe</Image>
      <Image condition="end with">certutil.exe</Image>
      <DestinationPort condition="is">445</DestinationPort>
      <DestinationPort condition="is">3389</DestinationPort>
      <DestinationPort condition="is">5985</DestinationPort>
      <DestinationPort condition="is">8080</DestinationPort>
    </NetworkConnect>
    <FileCreate onmatch="include">
      <TargetFilename condition="contains">\Temp\</TargetFilename>
      <TargetFilename condition="contains">\Public\</TargetFilename>
      <TargetFilename condition="end with">.ps1</TargetFilename>
      <TargetFilename condition="end with">.bat</TargetFilename>
      <TargetFilename condition="end with">.exe</TargetFilename>
      <TargetFilename condition="end with">.dll</TargetFilename>
    </FileCreate>
    <RegistryEvent onmatch="include">
      <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
      <TargetObject condition="contains">Image File Execution Options</TargetObject>
      <TargetObject condition="contains">UserInitMprLogonScript</TargetObject>
    </RegistryEvent>
  </EventFiltering>
</Sysmon>
'@ | Set-Content -Path "C:\Sysmon\sysmonconfig.xml" -Encoding UTF8

& "C:\Sysmon\Sysmon64.exe" -accepteula -i "C:\Sysmon\sysmonconfig.xml"
```

Kiểm tra dịch vụ Sysmon đang chạy:

```powershell
Get-Service Sysmon64
```

### 3.3. Cài đặt Wazuh Agent và đẩy log Sysmon về Server

1. Tải bộ cài Wazuh Agent cho Windows (cùng phiên bản 4.x với Wazuh Server) và cài đặt, chỉ định `WAZUH_MANAGER="192.168.164.137"` và đặt `WAZUH_AGENT_NAME`:
   * Trên máy 1: `Win10`
   * Trên máy 2: `Remote-PC-002`
2. Mở file `C:\Program Files (x86)\ossec-agent\ossec.conf`, thêm khối sau vào bên trong cặp thẻ `<ossec_config>...</ossec_config>`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

3. Khởi động lại Wazuh Agent:

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
```

4. Kiểm tra trên `wazuh-server` xem cả 2 Agent đã ở trạng thái `Active`:

```bash
sudo /var/ossec/bin/agent_control -l
```

### 3.4. Triển khai bộ script Active Response tùy chỉnh

Wazuh Agent gọi các lệnh tùy chỉnh (tiền tố `!`) nằm trong `C:\Program Files (x86)\ossec-agent\active-response\bin\` và truyền dữ liệu JSON qua `stdin`. Chạy khối lệnh sau trên **PowerShell (Admin)** của **cả 2 máy Windows** để tạo `th-handler.ps1` cùng 3 file `.cmd` gọi bọc:

```powershell
$ar = "C:\Program Files (x86)\ossec-agent\active-response"
$arBin = "$ar\bin"

@'
param([string]$Action = "isolate")
$logFile = "C:\Program Files (x86)\ossec-agent\active-response\th-custom.log"
Add-Content -Path $logFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [start] Action=$Action"
$raw = [Console]::In.ReadLine()
Add-Content -Path $logFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [$Action] RAW=$raw"
if (-not $raw) { exit 0 }
try {
    $j = $raw | ConvertFrom-Json
    $argsList = $j.parameters.extra_args
    $u = if ($argsList.Count -ge 2) { $argsList[1] } elseif ($argsList.Count -eq 1) { $argsList[0] } else { "" }
    if ($u -match '\\') { $u = ($u -split '\\')[-1] }
    $u = $u.Trim()
    $blocked = @("Administrator", "Admin", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")
    if ($u -and ($blocked -notcontains $u)) {
        if ($Action -eq "isolate") {
            $out = net user $u /active:no 2>&1
            Add-Content -Path $logFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [isolate] user=$u out=$out"
        } elseif ($Action -eq "restore") {
            $out = net user $u /active:yes 2>&1
            Add-Content -Path $logFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [restore] user=$u out=$out"
        }
    } else {
        Add-Content -Path $logFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [skip] protected/empty user='$u'"
    }
} catch {
    Add-Content -Path $logFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [error] $_"
}
'@ | Set-Content -Path "$arBin\th-handler.ps1" -Encoding ASCII

$cmdIso = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$arBin\th-handler.ps1`" -Action isolate"
$cmdRes = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$arBin\th-handler.ps1`" -Action restore"

Set-Content -Path "$arBin\th-isolate-remote.cmd" -Value $cmdIso -Encoding ASCII
Set-Content -Path "$arBin\th-isolate-lan.cmd"    -Value $cmdIso -Encoding ASCII
Set-Content -Path "$arBin\th-restore-host.cmd"   -Value $cmdRes -Encoding ASCII
```

Kiểm tra nhanh đường ống thực thi cục bộ (an toàn, không khóa tài khoản):

```powershell
'{"version":1,"command":"add","parameters":{"extra_args":["CASE-TEST","WIN10\\Administrator"],"alert":{}}}' | & "$arBin\th-isolate-remote.cmd"
Get-Content "$ar\th-custom.log" -Tail 5
```

Kết quả đạt khi dòng cuối hiện `[skip] protected/empty user='Administrator'`.

---

## 4. Bước 3 — Dựng máy phân tích & điều phối (`kali-soc`)

Thực hiện trên máy ảo **Kali Linux (`192.168.164.138`)**.

### 4.1. Cài đặt gói hệ thống và tải mã nguồn

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip iptables curl

git clone https://github.com/kechancuuvodanh/DACN_ThreatHunting.git
cd DACN_ThreatHunting

python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

*(Nếu repository chưa có `requirements.txt`, cài các thư viện chính bằng `pip install requests urllib3` và các gói được import trong `config/` hoặc `engines/`.)*

### 4.2. Cấu hình kết nối (`config/settings.py`)

Cập nhật các thông số trong `config/settings.py` theo địa chỉ IP và tài khoản Wazuh của bạn (không commit mật khẩu/API key thật lên Git):

```python
WAZUH_INDEXER_URL  = "https://192.168.164.137:9200"
WAZUH_INDEXER_USER = "<INDEXER_USER>"
WAZUH_INDEXER_PASS = "<INDEXER_PASS>"

WAZUH_API_URL  = "https://192.168.164.137:55000"
WAZUH_API_USER = "<WAZUH_API_USER>"
WAZUH_API_PASS = "<WAZUH_API_PASS>"

AUTO_RESPONSE_CONFIG = {
    "enabled": True,
    "mode": "WAZUH_API",
    "trigger_tiers": ("P1-KHẨN CẤP",),
    "require_high_risk_k1_for_auto": True,
    "admin_auto_contain": False,
    "system_auto_contain": False,
}
```

Cấu hình mô-đun trợ lý AI (`engines/ai_analyst.py`):

Mặc định hệ thống dùng **AI chạy nội bộ** qua [Ollama](https://ollama.com), dữ liệu hồ sơ không rời khỏi mạng. Trên máy chạy AI, tạo model từ `Modelfile`:

```
FROM qwen3.5:4b
PARAMETER num_ctx 8192
```

```bash
ollama pull qwen3.5:4b
ollama create qwen-soc -f Modelfile
```

Khai báo trong `.env` trên Kali, rồi kiểm tra:

```bash
AI_PROVIDER=ollama
AI_MODEL=qwen-soc
AI_BASE_URL=http://<IP máy chạy AI>:11434/v1
```

```bash
python3 scripts/kiem_tra_ai.py
```

Ollama không có mật khẩu, nên chỉ mở cổng cho IP của Kali. Nếu muốn dùng dịch vụ bên ngoài (`gemini`, `groq`, `openai`), phải tự đặt `AI_PROVIDER`, `AI_MODEL` và `AI_API_KEY`; khi đó dữ liệu hồ sơ sẽ được gửi ra Internet.

### 4.3. Cấp quyền `sudo` không cần mật khẩu cho `iptables`

Để `engines/response.py` có thể tự động thêm/gỡ rule chặn IP cửa ngõ (`sudo -n iptables`):

```bash
sudo visudo -f /etc/sudoers.d/threat-hunting-iptables
```

Thêm dòng sau (thay `kali` bằng user Linux đang chạy dự án):

```text
kali ALL=(root) NOPASSWD: /usr/sbin/iptables
```

Kiểm tra quyền thực thi:

```bash
sudo -n iptables -S INPUT
```

### 4.4. Kiểm tra kết nối từ Kali sang Wazuh trước khi chạy hệ thống

```bash
# 1. Kiểm tra Wazuh Indexer có log sysmon
curl -sk -u "<INDEXER_USER>:<INDEXER_PASS>" "https://192.168.164.137:9200/wazuh-alerts-*/_count?q=rule.groups:sysmon"

# 2. Kiểm tra lấy JWT token từ Wazuh Manager API
curl -sk -u "<WAZUH_API_USER>:<WAZUH_API_PASS>" -X POST "https://192.168.164.137:55000/security/user/authenticate"
```

Cả 2 lệnh trả về JSON hợp lệ (`count > 0` và có trường `token`) là hạ tầng kết nối đã thông.

### 4.5. Khởi chạy Web SOC Dashboard

```bash
bash scripts/start_all.sh --restart
# Hoặc chạy trực tiếp:
bash run_web.sh
```

Kiểm tra cổng lắng nghe:

```bash
ss -tlnp | grep 8080
# Kỳ vọng thấy: 0.0.0.0:8080
```

Mở trình duyệt tại `http://192.168.164.138:8080` (hoặc `http://127.0.0.1:8080` trên Kali).

---

## 5. Bước 4 — Chạy kịch bản kiểm thử toàn luồng

Trước khi chạy kịch bản mô phỏng trên Windows, nếu Windows Defender chặn thư mục test trong lab, thêm ngoại lệ cho `C:\TH_Tools` trong **Windows Security -> Virus & threat protection -> Exclusions**.

### Kịch bản 1: Tài khoản thường trên máy từ xa (`Remote-PC-002` / `WIN10\TTT`)

Mục tiêu: kiểm chứng phát hiện `P1-KHẨN CẤP`, tự động khóa 2 lớp, chống khóa trùng, mở khóa đồng bộ và tự khóa lại khi có tấn công mới.

1. Đăng nhập tài khoản `TTT` trên `Remote-PC-002` và chạy chuỗi mô phỏng hậu khai thác (tạo tiến trình PowerShell/LOLBin, thả tệp tạm, ghi khóa Registry `UserInitMprLogonScript`).
2. Đợi 20–30 giây cho log Sysmon đẩy về Wazuh Indexer, sau đó bấm **Chạy rà soát** trên giao diện Web (`:8080`).
3. Kiểm chứng đồng thời 2 lớp:
   * Trên **`Remote-PC-002`** (PowerShell):
     ```powershell
     net user TTT | findstr /i "Account active"
     # Kỳ vọng: Account active               No

     $c = New-Object System.Net.Sockets.TcpClient; $ok = $c.ConnectAsync("192.168.164.138", 8080).Wait(2000); Write-Host $(if ($ok -and $c.Connected) {'OPEN'} else {'BLOCKED/TIMEOUT'}); $c.Close()
     # Kỳ vọng: BLOCKED/TIMEOUT

     Get-Content "C:\Program Files (x86)\ossec-agent\active-response\th-custom.log" -Tail 5
     ```
   * Trên **`kali-soc`**:
     ```bash
     sudo -n iptables -S INPUT | grep 192.168.64.130
     # Kỳ vọng: -A INPUT -s 192.168.64.130/32 -j DROP
     ```
4. **Kiểm chứng chống lặp & mở khóa:**
   * Bấm **Chạy rà soát** thêm lần nữa khi đang khóa -> hệ thống bỏ qua (`SKIPPED_DUPLICATE`), không gửi lệnh trùng.
   * Bấm **Mở khóa** trên Web UI -> `Account active` trở về `Yes`, cổng `8080` mở lại `OPEN`, luật `iptables` được xóa.
   * Bấm **Chạy rà soát** ngay (không chạy tấn công mới) -> không bị khóa lại trên log cũ (`SKIPPED_AFTER_RESTORE`).
   * Chạy lại kịch bản tấn công mới -> hệ thống nhận diện sự kiện mới sau `restored_at` và tự động khóa lại bình thường.

### Kịch bản 2: Lạm dụng đặc quyền quản trị vùng LAN (`Win10` / `WIN10\Admin`)

Mục tiêu: kiểm chứng phát hiện các kỹ thuật MITRE ATT&CK (`T1047`, `T1564.001`, `T1546.012`, `T1053.005`) và rào chắn **Guardrail** không tự khóa tài khoản `Admin`.

1. Trên máy **`Win10`**, mở PowerShell bằng quyền Administrator (`WIN10\Admin`), tạo và chạy file `C:\TH_Tools\Scenario2_LAN_Admin.ps1`:

```powershell
New-Item -ItemType Directory -Path "C:\TH_Tools" -Force | Out-Null

@'
$stageDir = "C:\Users\Public\TH_Admin_Stealth"
$stageBat = Join-Path $stageDir "maint.bat"
$ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\TH_DummyApp.exe"
$taskName = "TH_Lab_Stealth_Task"

New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
wmic.exe process call create "cmd.exe /c whoami > NUL" | Out-Null
Set-Content -Path $stageBat -Value "@echo off`r`necho TH_ADMIN_STEALTH_OK" -Encoding ASCII
attrib.exe +h +s $stageBat
New-Item -Path $ifeoPath -Force | Out-Null
New-ItemProperty -Path $ifeoPath -Name "Debugger" -Value $stageBat -PropertyType String -Force | Out-Null
schtasks.exe /Create /TN $taskName /TR $stageBat /SC ONCE /ST 23:59 /F | Out-Null

Start-Sleep -Seconds 5
schtasks.exe /Delete /TN $taskName /F | Out-Null
Remove-Item -Path $ifeoPath -Recurse -Force -ErrorAction SilentlyContinue
attrib.exe -h -s $stageBat 2>$null
Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue
'@ | Set-Content -Path "C:\TH_Tools\Scenario2_LAN_Admin.ps1" -Encoding UTF8

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\TH_Tools\Scenario2_LAN_Admin.ps1"
```

2. Đợi 25–30 giây rồi bấm **Chạy rà soát** trên Web UI.
3. Kiểm chứng:
   * Giao diện Web tạo hồ sơ `P1-KHẨN CẤP` cho `Win10` (`WIN10\Admin`) nhưng dừng ở trạng thái **`PENDING_APPROVAL`** (chờ quản trị viên phê duyệt).
   * Trên `Win10`, kiểm tra `net user Admin | findstr /i "Account active"` vẫn giữ nguyên **`Yes`**.

---

## 6. Cấu trúc mã nguồn

```text
DACN_ThreatHunting/
├── main.py                     # Chạy quy trình săn tìm qua CLI
├── validate_case.py            # Kiểm chứng hồ sơ
├── run_web.sh / reload.sh      # Script khởi chạy và nạp lại dịch vụ
├── scripts/start_all.sh        # Quản lý tiến trình hệ thống
├── config/settings.py          # Tham số kết nối Wazuh, chính sách ứng phó, cấu hình AI
├── core/                       # Truy vấn log, nối chuỗi sự kiện, chấm điểm ưu tiên
├── engines/
│   ├── response.py             # Điều phối Wazuh API, iptables, Guardrail, máy trạng thái
│   └── ai_analyst.py           # Kết nối AI (mặc định nội bộ qua Ollama)
├── ui/web/server.py            # Web SOC Dashboard (cổng 8080)
└── data/
    ├── cases/                  # Biên bản hồ sơ (.txt) và cases_index.json
    └── evidence/               # Bằng chứng rà soát, response_state.json, response_audit.jsonl
```

---

## 7. Xử lý sự cố thường gặp

| Triệu chứng | Nguyên nhân thường gặp | Cách kiểm tra & khắc phục |
| :--- | :--- | :--- |
| Wazuh API trả `HTTP 200` nhưng Windows không khóa tài khoản (`Account active: Yes`) | Chưa chép đủ `th-handler.ps1` / `th-*.cmd` vào `active-response\bin\` hoặc script `.cmd` bị lỗi cú pháp | Xem `C:\Program Files (x86)\ossec-agent\active-response\th-custom.log` và lọc `ERROR: (1317)` trong `ossec.log`. |
| Mở khóa xong, chạy tấn công mới nhưng không tự khóa lại | Lệch múi giờ (UTC vs UTC+7) giữa Windows/Wazuh và Kali hoặc hồ sơ cũ vẫn còn trạng thái `ACTIVE_CONTAINMENT` | Đồng bộ múi giờ trên các máy, kiểm tra `restored_at` trong `data/evidence/response_state.json` và nhật ký `data/evidence/response_audit.jsonl`. |
| Không chặn được cổng `8080` từ Windows dù đã khóa | `kali` chưa có quyền `NOPASSWD` cho `iptables` hoặc Web server chỉ bind `127.0.0.1` | Chạy `sudo -n iptables -S INPUT` và `ss -tlnp \| grep 8080` trên Kali. |
| Cửa sổ PowerShell tự tắt hoặc mất file kịch bản trên Windows | Windows Defender cách ly file mô phỏng trong `C:\TH_Tools` | Kiểm tra **Protection history**, thêm thư mục `C:\TH_Tools` vào **Exclusions** và chạy qua `cmd.exe /k powershell.exe ...`. |
| Trợ lý AI báo không kết nối được | Ollama chưa chạy, sai `AI_BASE_URL` hoặc tường lửa chặn cổng 11434 | Chạy `python3 scripts/kiem_tra_ai.py` trên Kali và làm theo thông báo. |