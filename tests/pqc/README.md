# WPA3-PQC 시험

CI(`.github/workflows/pqc.yml`)와 같은 명령어입니다. 저장소 최상위에서 실행합니다.

```bash
# Ubuntu 24.04
sudo apt install build-essential cmake ninja-build pkg-config libssl-dev \
    libnl-3-dev libnl-genl-3-dev libnl-route-3-dev \
    qemu-system-x86 busybox-static cpio iw iproute2 iputils-ping kmod zstd

tests/pqc/build-liboqs.sh build/oqs             # 정해진 버전의 liboqs-80211
tests/pqc/build-hostap.sh build/pqc build/oqs   # PQC를 켠 hostapd, wpa_supplicant
tests/pqc/build-hostap.sh build/no-pqc          # PQC를 끈 빌드
tests/pqc/hwsim/run.sh build/pqc                # 가상 무선 시험
```

## 가상 무선 시험

`hwsim/run.sh`는 Ubuntu 커널을 받아 QEMU로 부팅하고, `mac80211_hwsim` 가상 무선 장치 두 개로
AP와 STA를 연결한 뒤 ping까지 확인합니다. root 권한이 필요 없고 호스트의 네트워크를 건드리지 않습니다.

- `hwsim/tests-base`: 모든 빌드에서 실행하는 SAE, WPA2-PSK 연결
- `hwsim/tests-pqc`: ML-KEM 구현을 켠 빌드에서만 실행하는 연결,
  PMKSA 재연결, PTK 갱신, 혼합 네트워크, 연결되면 안 되는 조합
- `hwsim/cfg/`: 각 시험의 AP, STA 설정

시험을 더하려면 설정 파일을 만들고 위 두 파일 중 하나에 한 줄을 추가합니다.
