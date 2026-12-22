# IP切替 (IPSwitcher)

登録しておいたIPアドレスの設定を、ボタン1つで切り替えるWindows用アプリです。

![画面の例](docs/manual/main.png)

- **ダウンロード:** [最新のリリース](https://github.com/hidetako/IPSwitcher/releases/latest) の `IPSwitcher-Setup-x.y.z.exe`
- **使い方:** [取扱説明書 (PDF)](docs/IPSwitcher-manual.pdf)
- **対応:** Windows 10 / 11 (64ビット)。IPアドレスの変更に管理者権限が必要です。

## 開発

- `build.bat` … Windows標準のC#コンパイラで `bin\IPSwitcher.exe` を作ります。
- `installer/IPSwitcher.iss` … インストーラー (Inno Setup 6)
- `docs/manual/manual.html` … 説明書の元原稿。ブラウザーの印刷でPDFにします。
- `main` にpushするたびに、GitHub ActionsがWindows上でビルドとテストを行います。

### 新しい版を出す

1. `src/IPSwitcher.cs` の `AssemblyVersion` と `AssemblyFileVersion` を上げる(例: `1.1.0.0`)
2. `docs/release-notes/v1.1.0.md` に変更点を書く
3. `main` にpushする
4. GitHubの Actions → build → Run workflow で「リリースとして公開する」にチェックを入れて実行する

テストに通ると、タグが作られ、インストーラーと説明書がリリースに登録されます。利用者のアプリには次の確認時に更新の案内が出ます。
