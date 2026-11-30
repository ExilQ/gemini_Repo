# ZeroDelay Sandbox (단일 PC · 무설치 · 0ms 드래그앤드롭 격리 실행기)

원격 PC, 가상머신, Sandboxie, PowerShell, Python 등 별도 도구 설치 없이 **단일 Windows 데스크톱 PC에서 `.msi` 하나만 설치해 `.exe`를 끌어다 놓으면 즉시 격리 실행**하는 앱입니다.

## 격리 방식 (Windows 네이티브 커널 격리 · 딜레이 0ms)
- **강력 격리 (AppContainer · 기본값):** Windows 커널의 AppContainer 보안 경계로 실행합니다. 지정된 격리 폴더 외의 호스트 파일·레지스트리 접근이 원천 차단되며, 인터넷 차단·클립보드 차단·종료 시 흔적 자동 삭제를 지원합니다.
- **호환 격리 (Low Integrity):** AppContainer에서 실행되지 않는 구형 Win32 앱용 모드입니다. 관리자 권한·특권을 제거하고 Low Integrity 토큰으로 실행해 호스트 파일 및 레지스트리 변조를 차단합니다.
- **Job Object 감시:** 강제 종료 시 실행한 앱이 몰래 띄운 하위(자식) 프로세스까지 한 번에 종료합니다.

## MSI 빌드 및 설치
1. 이 저장소의 `main` 브랜치에 올리면 **Actions → Build ZeroDelay Sandbox MSI**가 자동 실행됩니다.
2. 완료 후 **Artifacts → `ZeroDelaySandbox-MSI`**에서 `ZeroDelaySandbox-2.0.0.msi`를 내려받아 설치합니다.
3. 바탕화면의 **ZeroDelay Sandbox**를 열고 `.exe` 파일(또는 앱 폴더)을 창에 끌어다 놓으면 바로 격리 실행됩니다.
