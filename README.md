# 🗑️ Secure File Shredder

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/Dependencies-Zero-2EA44F?style=for-the-badge" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <a href="#-tiếng-việt">🇻🇳 Tiếng Việt</a> •
  <a href="#-english">🇬🇧 English</a>
</p>

---

## 🇻🇳 Tiếng Việt

### Giới thiệu
**Secure File Shredder** là công cụ dòng lệnh (CLI) và thư viện viết bằng **Python thuần** (không cần thư viện ngoài), giúp **ghi đè nhiều lớp dữ liệu ngẫu nhiên / theo chuẩn lên file trước khi xóa vĩnh viễn**, làm gián đoạn khả năng khôi phục dữ liệu nhạy cảm bằng các công cụ phục hồi file thông thường.

### Tính năng nổi bật
| Tính năng | Mô tả |
|---|---|
| **Nhiều chuẩn ghi đè (Profiles)** | Hỗ trợ `fast` (1 lượt ngẫu nhiên CSPRNG), `dod` (3 lượt chuẩn DoD 5220.22-M: `0x00 → 0xFF → random`), `dod7` (7 lượt DoD ECE), và `random` tùy chỉnh số lượt (`-n/--passes`) + tùy chọn lượt cuối ghi toàn số 0 (`-z/--zero`). |
| **Ghi trực tiếp xuống đĩa (`fsync`)** | Ghi đè theo từng khối `64 KiB` (tiết kiệm RAM với file lớn) và gọi `flush()` + `os.fsync()` sau mỗi lượt để đẩy dữ liệu khỏi bộ nhớ đệm hệ điều hành. |
| **Che giấu tên file & cắt rỗng** | Tự động cắt kích thước file về `0 byte` và đổi tên ngẫu nhiên nhiều lần trước khi `unlink`, hạn chế lộ tên file gốc trong metadata hệ thống tập tin. |
| **Xác minh sau ghi đè (`--verify`)** | Đọc kiểm tra lại nội dung đĩa sau lượt ghi đè cuối cùng để đảm bảo dữ liệu gốc đã bị thay thế hoàn toàn. |
| **An toàn & linh hoạt** | Hỗ trợ xem trước không xóa (`--dry-run`), hỏi xác nhận `YES`, xử lý thư mục đệ quy (`-r`), ghi đè file chỉ đọc (`-f`), và tự động từ chối đi theo symbolic link để tránh xóa nhầm. |

### Cấu trúc dự án
```text
secure-file-shredder/
├── shredder/
│   ├── __init__.py
│   ├── patterns.py       # Định nghĩa chuẩn ghi đè (fast, dod, dod7, random)
│   └── core.py           # Ghi đè streaming, fsync, kiểm tra, đổi tên & xóa file/thư mục
├── tests/
│   ├── __init__.py
│   └── test_shredder.py  # Bộ kiểm thử tự động (unittest)
├── main.py               # Điểm chạy CLI & Menu tương tác song ngữ
├── LICENSE
└── README.md
```

### Cài đặt & Yêu cầu
- Yêu cầu **Python 3.8+** (chỉ dùng thư viện chuẩn của Python).
```bash
git clone https://github.com/quocthinh205/secure-file-shredder.git
cd secure-file-shredder
```

### Hướng dẫn sử dụng

#### 1. Chế độ Menu tương tác
Chạy không kèm tham số để mở menu tương tác:
```bash
python main.py
```

#### 2. Chế độ dòng lệnh (CLI)
- **Xem trước trước khi hủy (`--dry-run`, an toàn — không sửa/xóa file):**
  ```bash
  python main.py secret.txt --profile dod --dry-run
  ```
- **Hủy file theo chuẩn DoD 3 lượt (`0x00 → 0xFF → random`) kèm xác minh:**
  ```bash
  python main.py secret.txt --profile dod --verify
  ```
- **Hủy nhanh nhiều file không hỏi xác nhận (`-y`), tùy chỉnh 5 lượt ngẫu nhiên + lượt cuối ghi `0x00`:**
  ```bash
  python main.py doc1.pdf keys.txt --passes 5 --zero --verify -y
  ```
- **Hủy toàn bộ thư mục đệ quy (`-r`) và ghi đè cả file chỉ đọc (`-f`):**
  ```bash
  python main.py ./sensitive_folder -r --profile dod -f -y
  ```
- **Chỉ ghi đè dữ liệu mà không xóa file (`--no-delete`, hữu ích để kiểm thử):**
  ```bash
  python main.py sample.bin --profile fast --zero --no-delete -y
  ```

#### 3. Chạy bộ kiểm thử (Unit Tests)
```bash
python -m unittest discover -s tests -v
```

> ⚠️ **Lưu ý kỹ thuật về SSD & hệ thống file hiện đại:** Trên ổ cứng HDD truyền thống, việc ghi đè nhiều lớp rất hiệu quả để ngăn khôi phục. Tuy nhiên trên **SSD/NVMe** (có cơ chế *wear leveling*) hoặc hệ thống file *Copy-on-Write* (Btrfs, ZFS, APFS) và *journaling*, dữ liệu mới có thể được ghi sang block vật lý khác. Với dữ liệu tối mật trên SSD, bạn nên kết hợp **mã hóa toàn bộ ổ đĩa (Full-Disk Encryption)** như BitLocker / FileVault / LUKS cùng cơ chế TRIM hoặc ATA Secure Erase.

---

## 🇬🇧 English

### Introduction
**Secure File Shredder** is a zero-dependency **Python** CLI tool and library that **overwrites sensitive files with multiple passes of cryptographically secure random and structured byte patterns before deleting them**, hindering recovery by standard file-undelete utilities.

### Key Features
| Feature | Description |
|---|---|
| **Multiple Overwrite Profiles** | Supports `fast` (1 CSPRNG random pass), `dod` (3-pass DoD 5220.22-M: `0x00 → 0xFF → random`), `dod7` (7-pass DoD ECE), and custom random pass counts (`-n/--passes`) with an optional final zero pass (`-z/--zero`). |
| **Chunked Streaming & `fsync`** | Overwrites files in `64 KiB` chunks (low memory footprint) and calls `flush()` + `os.fsync()` after every pass to push data past OS write buffers. |
| **Truncation & Filename Obfuscation** | Truncates the file to `0` bytes and renames it several times with random hex names before unlinking to obscure directory metadata. |
| **Post-Overwrite Verification (`--verify`)** | Reads back the final pass to confirm the original bytes were overwritten on disk before unlinking. |
| **Safety Controls** | Includes `--dry-run` preview mode, explicit `YES` confirmation prompt, recursive directory shredding (`-r`), read-only override (`-f`), and symlink protection (never follows symlinks). |

### Project Structure
```text
secure-file-shredder/
├── shredder/
│   ├── __init__.py
│   ├── patterns.py       # Overwrite profiles (fast, dod, dod7, random)
│   └── core.py           # Streaming overwrite, fsync, verification, rename & unlink
├── tests/
│   ├── __init__.py
│   └── test_shredder.py  # Automated unit test suite
├── main.py               # CLI & bilingual interactive menu entry point
├── LICENSE
└── README.md
```

### Requirements & Setup
- Requires **Python 3.8+** (standard library only).
```bash
git clone https://github.com/quocthinh205/secure-file-shredder.git
cd secure-file-shredder
```

### Usage

#### 1. Interactive Menu Mode
Run without arguments to open the interactive prompt:
```bash
python main.py
```

#### 2. Command-Line Interface (CLI)
- **Preview without modifying or deleting (`--dry-run`):**
  ```bash
  python main.py secret.txt --profile dod --dry-run
  ```
- **Shred a file with 3-pass DoD 5220.22-M and verify:**
  ```bash
  python main.py secret.txt --profile dod --verify
  ```
- **Shred multiple files non-interactively (`-y`) with 5 custom random passes + final zero pass:**
  ```bash
  python main.py doc1.pdf keys.txt --passes 5 --zero --verify -y
  ```
- **Recursively shred a directory (`-r`), forcing read-only files (`-f`):**
  ```bash
  python main.py ./sensitive_folder -r --profile dod -f -y
  ```
- **Overwrite data in-place without deleting (`--no-delete`):**
  ```bash
  python main.py sample.bin --profile fast --zero --no-delete -y
  ```

#### 3. Running Tests
```bash
python -m unittest discover -s tests -v
```

> ⚠️ **Hardware & Filesystem Note:** Software multi-pass overwriting is effective on traditional magnetic HDDs, but modern **SSDs/NVMe drives** (due to wear leveling) and **Copy-on-Write / journaling filesystems** (Btrfs, ZFS, APFS) may write new data to different physical blocks. For high-sensitivity data on SSDs, always pair shredding with **Full-Disk Encryption** (BitLocker, FileVault, LUKS) and TRIM / ATA Secure Erase.

---

## 📄 License
Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.
