# MBR dan GPT Analysis — Catatan & Penjelasan Detail

Dokumentasi ini merangkum konsep-konsep penting seputar struktur disk, proses booting, serta analisis forensik terhadap **MBR (Master Boot Record)** dan **GPT (GUID Partition Table)**, berdasarkan materi room *"MBR and GPT Analysis"* di TryHackMe.

---

## Daftar Isi

1. [Konsep Dasar Partisi Disk](#1-konsep-dasar-partisi-disk)
2. [Proses Boot Sistem](#2-proses-boot-sistem)
3. [Struktur MBR (Master Boot Record)](#3-struktur-mbr-master-boot-record)
4. [Ancaman yang Menyerang MBR](#4-ancaman-yang-menyerang-mbr)
5. [Studi Kasus: Perbaikan MBR yang Rusak](#5-studi-kasus-perbaikan-mbr-yang-rusak)
6. [Struktur GPT (GUID Partition Table)](#6-struktur-gpt-guid-partition-table)
7. [Ancaman yang Menyerang GPT](#7-ancaman-yang-menyerang-gpt)
8. [Studi Kasus: UEFI Bootkit](#8-studi-kasus-uefi-bootkit)
9. [Ringkasan Perbandingan MBR vs GPT](#9-ringkasan-perbandingan-mbr-vs-gpt)
10. [Referensi Alat yang Digunakan](#10-referensi-alat-yang-digunakan)

---

## 1. Konsep Dasar Partisi Disk

Hard disk pada dasarnya adalah ruang penyimpanan mentah yang perlu "dipetakan" agar sistem operasi tahu di mana data disimpan. Pemetaan ini dilakukan lewat **partisi** — pembagian logis disk menjadi beberapa bagian (seperti drive `C:`, `D:`, `E:` di Windows).

Agar sistem tahu bagaimana partisi-partisi ini disusun, disk memerlukan sebuah skema pemetaan. Dua skema yang paling umum digunakan adalah:

- **MBR (Master Boot Record)** — skema lama, digunakan oleh firmware BIOS.
- **GPT (GUID Partition Table)** — skema modern, digunakan oleh firmware UEFI.

Skema ini disimpan di sektor pertama disk — lokasi pertama yang dibaca komputer saat dinyalakan. Karena posisinya yang krusial dalam proses boot, area ini menjadi target favorit malware jenis **bootkit**, yaitu malware yang bersembunyi di MBR/GPT untuk mengambil alih sistem sebelum OS sempat dimuat.

---

## 2. Proses Boot Sistem

Proses booting komputer dapat digambarkan sebagai berikut:

1. **Power-On** — Tombol power ditekan, motherboard mengirim sinyal listrik untuk menyalakan CPU dan komponen lain.
2. **BIOS/UEFI Mengambil Alih** — Firmware inilah yang pertama kali dijalankan, bukan langsung sistem operasi.
   - **BIOS**: mode 16-bit, mendukung disk hingga 2TB, menggunakan skema MBR.
   - **UEFI**: mode 32/64-bit, mendukung disk hingga 9 zettabyte, menggunakan skema GPT, serta memiliki fitur keamanan tambahan seperti **Secure Boot**.
3. **POST (Power-On Self-Test)** — Firmware melakukan pengecekan hardware (CPU, RAM, keyboard, dll). Jika ada masalah, akan muncul beep code atau pesan error.
4. **Mencari Bootable Device** — BIOS/UEFI memindai perangkat (SSD, HDD, USB) untuk menemukan device yang bisa di-boot, lalu membaca sektor pertamanya (tempat MBR/GPT berada).
5. **Eksekusi MBR/GPT** — Skema partisi inilah yang mengarahkan proses selanjutnya hingga OS berhasil dimuat.

**Cara cek firmware yang digunakan (Windows):**
```
Windows + R → ketik msinfo32 → lihat kolom "BIOS Mode"
```

**Cara cek skema partisi disk (PowerShell):**
```powershell
Get-Disk
```

---

## 3. Struktur MBR (Master Boot Record)

MBR terletak di sektor pertama disk dan berukuran tepat **512 byte**. Strukturnya terbagi menjadi tiga bagian:

| Bagian | Rentang Byte | Fungsi |
|---|---|---|
| Bootloader Code | 0 – 445 | Kode mesin kecil yang mencari partisi bootable dan menyerahkan kendali ke partisi tersebut |
| Partition Table | 446 – 509 | Berisi hingga 4 entri partisi utama, masing-masing 16 byte |
| MBR Signature | 510 – 511 | Nilai tetap `55 AA` sebagai tanda validitas MBR |

Karena 512 byte dibagi 16 byte per baris menghasilkan 32 baris, saat MBR dibuka di hex editor (misalnya **HxD**), akan terlihat 32 baris data.

### Struktur Satu Entri Partisi (16 byte)

| Byte | Isi |
|---|---|
| 0 | Boot Indicator (`80` = bootable, `00` = tidak bootable) |
| 1–3 | Starting CHS (Cylinder-Head-Sector), format pengalamatan lama |
| 4 | Partition Type (contoh: `07` = NTFS) |
| 5–7 | Ending CHS |
| 8–11 | Starting LBA (Logical Block Addressing) — format modern |
| 12–15 | Jumlah total sektor pada partisi |

### Perhitungan Penting

- **Lokasi awal partisi** = Starting LBA × 512 byte
- **Ukuran partisi** = Jumlah Sektor × 512 byte

### Catatan Little-Endian

Data pada MBR disimpan dalam format **little-endian** (byte paling tidak signifikan ditulis lebih dulu), sehingga urutan byte harus dibalik dulu sebelum dikonversi ke desimal.

Contoh:
```
Hex terbaca:   00 B0 23 03
Setelah dibalik: 03 23 B0 00   → baru dikonversi ke desimal
```

### Kegunaan dalam Forensik

Memahami struktur MBR secara manual berguna untuk:
- Mendeteksi partisi tersembunyi (tempat data berbahaya disembunyikan)
- Memulihkan data dari partisi yang terhapus (via LBA & jumlah sektor)
- Mendiagnosis masalah boot (boot indicator salah, bootloader korup)
- Mendeteksi manipulasi malware (signature `55 AA` hilang/berubah, entri partisi mencurigakan)

### Ringkasan Alur Boot via MBR

```
BIOS → MBR (bootloader code) → cek partition table
     → temukan partisi bootable → load secondary bootloader
     → load kernel OS → load driver & service → tampil layar login
```

---

## 4. Ancaman yang Menyerang MBR

| Jenis Ancaman | Cara Kerja | Contoh |
|---|---|---|
| **Bootkit** | Menyisipkan diri ke MBR agar dieksekusi sebelum OS, sehingga bisa melewati proteksi level OS. Bahkan install ulang OS tidak menghapusnya karena posisinya di bawah OS. | — |
| **Ransomware bergaya MBR** | Mengganti MBR asli dengan versi berbahaya sehingga sistem tidak bisa boot normal dan menampilkan pesan tebusan | **Petya** (2016, enkripsi MBR), **Bad Rabbit** (menimpa MBR dengan bootloader sendiri) |
| **Wiper Malware** | Tidak mencuri atau memeras, tapi menghancurkan — menimpa MBR dengan data sampah sehingga sistem mati total | **Shamoon** |

Meski MBR sudah banyak digantikan GPT, sistem legacy masih banyak digunakan sehingga risiko ini tetap relevan.

---

## 5. Studi Kasus: Perbaikan MBR yang Rusak

**Skenario:** Server database sebuah organisasi tiba-tiba tidak bisa boot setelah seorang karyawan membuka lampiran email berbahaya.

**Temuan:** Dua bagian MBR mengalami kerusakan:
1. Logical address partisi pertama (seharusnya `00 08 00 00`)
2. MBR Signature di akhir (seharusnya `55 AA`)

**Langkah Perbaikan:**

1. Buka file image disk (`MBR_Corrupted_Disk.001`) menggunakan **HxD**.
2. Cari bagian partition table yang rusak, perbaiki nilai LBA menjadi `00 08 00 00`.
3. Scroll ke akhir 512 byte MBR, pastikan nilai `55 AA` ada; jika tidak, ketik ulang secara manual.
4. Simpan perubahan (`File → Save`). Jika muncul error "Not enough space on disk" (karena HxD mencoba membuat backup), pilih **Yes** untuk menyimpan tanpa backup.
5. Verifikasi hasil perbaikan menggunakan **FTK Imager**:
   - `File → Add Evidence Item → Image File`
   - Pilih file image → `Finish`
   - Jika berhasil, struktur file system akan tampil normal (bukan lagi "Unrecognized file system").

Hasilnya: sistem kembali bisa di-boot setelah MBR diperbaiki.

---

## 6. Struktur GPT (GUID Partition Table)

GPT adalah skema partisi modern yang bekerja bersama firmware UEFI, dan menawarkan kapasitas serta fleksibilitas yang jauh lebih besar dibanding MBR.

### 6.1 Protective MBR (Sektor 0)

Meskipun disk menggunakan GPT, sektor pertama tetap menyerupai MBR — disebut **Protective MBR**. Fungsinya bukan untuk boot, melainkan sebagai "penjaga" agar tool lama berbasis MBR tidak salah mengira disk kosong lalu memformatnya.

Ciri-ciri Protective MBR:
- Hanya ada **satu** entri partisi, dengan tipe `EE` (menandakan "disk ini menggunakan GPT")
- Entri partisi lainnya berisi nol semua
- Tetap ada signature `55 AA` di offset 510–511

### 6.2 Primary GPT Header (Sektor 1)

Header ini berukuran 512 byte, namun hanya 92 byte pertama yang benar-benar dipakai (sisanya padding nol). Field-field pentingnya:

| Field | Keterangan |
|---|---|
| Signature | `45 46 49 20 50 41 52 54` → dibaca "EFI PART", penanda header GPT |
| Revision | Biasanya `00 00 01 00` → versi GPT 1.0 |
| Header Size | Biasanya `5C 00 00 00` (little-endian) → 92 byte |
| CRC32 of Header | Checksum untuk verifikasi integritas header |
| Reserved | Disediakan untuk kebutuhan masa depan |
| Current LBA | Lokasi header GPT saat ini (sektor 1) |
| Backup LBA | Lokasi header GPT cadangan (di akhir disk) |
| First/Last Usable LBA | Batas area yang boleh dipakai partisi pengguna |
| Disk GUID | ID unik 16 byte yang membedakan disk ini dari disk lain |
| Partition Entry Array LBA | Lokasi awal array entri partisi (umumnya sektor 2) |
| Number of Partition Entries | Umumnya 128 (`80 00 00 00`) |
| Size of Each Partition Entry | 128 byte per entri |
| CRC32 of Partition Array | Checksum integritas array partisi |

### 6.3 Partition Entry Array (mulai Sektor 2)

Setiap entri partisi berukuran **128 byte**, dengan total default **128 entri** (meski hanya sebagian yang terisi sesuai jumlah partisi aktual, sisanya nol).

Isi tiap entri:

1. **Partition Type GUID** — menunjukkan jenis partisi (misalnya EFI System Partition). Formatnya *mixed-endian*, sehingga perlu dibalik per bagian:
   - 4 byte pertama dibalik
   - 2 byte berikutnya dibalik
   - 2 byte berikutnya dibalik
   - 8 byte terakhir tetap
   
   Contoh hasil akhir GUID untuk EFI System Partition:
   `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`

2. **Unique Partition GUID** — ID unik untuk partisi tersebut (format sama, mixed-endian).
3. **Starting LBA / Ending LBA** — lokasi awal dan akhir partisi (perlu dibalik karena little-endian).
4. **Attributes** — flag tambahan (bootable, hidden, dll).
5. **Partition Name** — nama partisi, disimpan dalam format UTF-16 sepanjang 72 byte.

### 6.4 Cara Menghitung Offset Entri Partisi

Contoh: mencari GUID entri partisi ke-2.

```
Lokasi awal array partisi = 512 × 2 = 1024   (awal sektor ke-3)
Lokasi entri ke-2         = 1024 + 128 = 1152  (0x480 dalam hex)
```
16 byte pertama pada offset tersebut adalah Partition Type GUID.

### 6.5 Backup GPT Header & Backup Partition Array

Salah satu keunggulan utama GPT adalah redundansi. GPT menyimpan **Backup GPT Header** di sektor terakhir disk, serta **Backup Partition Entry Array** tepat sebelumnya. Jika struktur utama rusak (karena hardware, malware, atau kesalahan pengguna), data cadangan ini bisa dipakai untuk pemulihan penuh.

---

## 7. Ancaman yang Menyerang GPT

| Jenis Ancaman | Cara Kerja | Pertahanan |
|---|---|---|
| **Bootkit (via ESP)** | Menyusup ke *EFI System Partition* (ESP) dan mengganti file `.efi` legit dengan versi berbahaya | **Secure Boot** — memverifikasi tanda tangan digital bootloader sebelum dieksekusi |
| **Ransomware** | Menargetkan struktur GPT, bahkan bisa mengenkripsi ESP untuk mencegah sistem boot meski GPT punya backup header | Backup header & partition array GPT memberi ketahanan tambahan |
| **Wiper Malware** | Menghapus/mengenkripsi baik struktur primer maupun backup GPT, termasuk ESP, sehingga pemulihan hampir mustahil | Perlindungan berlapis di level firmware & backup eksternal |

Poin penting: jika **Secure Boot dinonaktifkan atau salah konfigurasi**, semua proteksi ini bisa dilewati oleh penyerang.

---

## 8. Studi Kasus: UEFI Bootkit

**Konteks:** Pada era BIOS, bootkit menyusup ke MBR. Setelah beralih ke UEFI + GPT, bootloader tidak lagi berada di GPT itu sendiri, melainkan di dalam **EFI System Partition (ESP)** sebagai file `.efi` (contoh: `bootmgr.efi`, `bootx64.efi`).

**Skenario:** Sebuah organisasi menemukan indikasi bootkit di salah satu server Windows kritikalnya. Untungnya terdeteksi lebih awal sebelum ada kerusakan besar. Dugaan: bootkit telah memodifikasi `bootmgr.efi` dan menyembunyikan string terenkode di ruang kosong awal file tersebut.

File yang dianalisis: `bootmgr.efi`

**Langkah Analisis:**
1. Buka file `.efi` yang dicurigai menggunakan **HxD**.
2. Periksa ruang kosong (*unused space*) di awal file untuk mencari string yang disisipkan/dienkode.

**Poin Pembelajaran:**
- **Partisi tempat bootloader berada:** EFI System Partition (ESP)
- **Pertahanan utama:** Secure Boot, yang memverifikasi signature digital setiap file bootloader sebelum dieksekusi — jika file telah dimodifikasi, sistem akan menolak menjalankannya.

---

## 9. Ringkasan Perbandingan MBR vs GPT

| Aspek | MBR | GPT |
|---|---|---|
| Firmware pasangan | BIOS | UEFI |
| Ukuran disk maksimal | 2 TB | ~9 ZB |
| Jumlah partisi utama | 4 (atau 3 + 1 extended) | Hingga 128 |
| Lokasi data partisi | Satu sektor (sektor 0) | Tersebar di beberapa sektor |
| Redundansi/backup | Tidak ada | Ada (backup header + partition array di akhir disk) |
| Tanda validitas | Signature `55 AA` | Signature "EFI PART" + CRC32 checksum |
| Fitur keamanan boot | Tidak ada | Secure Boot (opsional, via UEFI) |
| Kerentanan utama | Bootkit, ransomware, wiper langsung di MBR | Bootkit/ransomware/wiper menyasar ESP atau struktur GPT |

---

## 10. Referensi Alat yang Digunakan

| Tool | Fungsi |
|---|---|
| **HxD** | Hex editor untuk membaca dan mengedit byte mentah pada MBR/GPT/file `.efi` |
| **FTK Imager** | Memverifikasi struktur file system pada image disk setelah perbaikan/analisis |
| **PowerShell (`Get-Disk`)** | Mengecek skema partisi (MBR/GPT) dari sistem Windows |
| **msinfo32** | Mengecek mode firmware (Legacy/UEFI) pada sistem Windows |

---

## Catatan Tambahan (Relevansi untuk CTF Forensics)

Untuk kebutuhan latihan CTF forensik, materi ini sangat relevan sebagai dasar analisis disk image (`.001`, `.dd`, `.img`, dll):

- Selalu ingat prinsip **little-endian** saat membaca nilai LBA, ukuran header, atau angka lain dari hex dump.
- Signature adalah "sidik jari" cepat untuk validasi: `55 AA` (MBR) dan `"EFI PART"` (GPT header).
- Struktur GPT yang mixed-endian pada GUID sering menjadi jebakan — pastikan hanya bagian tertentu dari GUID yang dibalik urutannya, bukan keseluruhan 16 byte.
- Backup header/partition array di akhir disk adalah tempat yang baik untuk dicek jika struktur primer tampak rusak atau sengaja dihapus oleh pelaku.
