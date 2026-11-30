# ZeroDelay Standalone MSI

로컬 PC에 PowerShell, Python, .NET, Moonlight를 별도 설치하지 않고 단일 `.msi` 설치만으로 실행 격리 및 초저지연 원격 스트리밍 런처를 배포하기 위한 저장소입니다.

## MSI 자동 빌드 방법
1. 이 저장소의 `main` 브랜치에 푸시되거나 **Actions → Build Standalone ZeroDelay MSI → Run workflow**를 실행합니다.
2. 빌드가 완료되면 **Artifacts → `ZeroDelay-Standalone-MSI`**에서 `ZeroDelay-1.0.0.msi`를 다운로드해 설치합니다.
