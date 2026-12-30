# Guardian Research

**AI agent 在電腦端的資源調用** · Windows 11 · Python 3.11+

多個 AI 助理同時編譯、搜尋、備份和寫入資料庫，使用者切回前景時，電腦還能讓一般工作準時執行嗎？Guardian 以工作階段管理本機工具，觀察排程延遲、記憶體與磁碟，再調整整組程序可用的資源。

[實驗方法與限制](METHODS.md) · [固定時槽探針](guardian/probe.py) · [改良控制規則](docs/capstone/final/variant.py) · [實驗資料](evidence/) · [現場示範](docs/capstone/showtime/)

## 如何引用與重現

[正式交件版本 v1.0-capstone](https://github.com/stantheman0128/Guardian-Research/releases/tag/v1.0-capstone) 固定在 [92a9042](https://github.com/stantheman0128/Guardian-Research/commit/92a90420147905644540b7ab9543f58d03749cae)。請以這份快照引用原始程式與數據。主分支另維護研究說明與自動驗算。

| 想確認的問題 | 對應資料 | 解讀範圍 |
|---|---|---|
| 背景產量與前景流暢度如何取捨？ | [十輪配對數據](evidence/paired.csv) · [統計程式](evidence/report.py) | 同一台電腦、同一組工作，背景產量以無控制組為 100% |
| 一次長停頓會漏掉幾個時槽？ | [固定時槽探針](guardian/probe.py) · [延遲注入](evidence/probe_trial.json) | 已知時槽的漏失率為（逾期嘗試數＋跳過數）÷ 已知時槽數。無法觀察的區間另列 |
| 真正的播放器掉了幾幀？ | [量測方法與限制](METHODS.md) | 60 Hz 排程探針無法回答這個問題，需要播放器的解碼與呈現計數 |

十輪歷史實驗採用舊探針紀錄回推。下表的 3.7% 只適用於這組回推結果。後續的調度引擎、交叉點煞和動態並行需要各自的對照測試。

## 先看結果

同一台電腦上，由 Claude Code 協調四個子代理執行固定工作。每輪輪換策略順序，共十輪。下表重現期末報告第五版的主要對照。

| 策略 | 探針錯過率估計 ↓ | 記憶體讀取時間 ↓ | AI 工作保留率 ↑ |
|---|---:|---:|---:|
| 不控制 | 48.0% | 34.2 ms | 100% |
| 降低優先順序 | 47.6% | 47.1 ms | 95% |
| 原版控制器 | 13.0% | 18.8 ms | 25% |
| **改良版控制器** | **3.7%** | **3.4 ms** | **45%** |

在這組負載中，改良版比原版多保留約 20.7 個百分點的背景產量，十輪的探針錯過率都較低。相較於不控制，背景產量仍損失約 55%。

報告中的「畫面錯過率」是依 60 Hz 模擬工作回推的準時完成量缺口。實際播放器掉幀需另行測量。十輪實驗早於新版固定時槽保護，無法據此單獨歸因於新增規則。

## 在本機驗算

下載並解壓縮，或使用 Git 取得本版。以下兩個驗算程式只讀取本倉庫的數據，使用 Python 標準函式庫，不需要 Windows、Claude 帳號或常駐服務。請使用一般模式執行，保留 Python 的斷言檢查。

```sh
git clone https://github.com/stantheman0128/Guardian-Research.git
cd Guardian-Research
python evidence/verify_results.py
python evidence/report.py
```

第一個程式檢查 315 筆主實驗樣本、兩種估計方式、18 次延遲注入結果與 Windows 限額回讀資料。第二個印出四組成績與成對差異。

## 讀程式

```mermaid
flowchart LR
  A[Agent 工作階段] --> B[本機工具與子程序]
  B --> C[Windows Job Object]
  P[一般優先權探針] --> H[壓力與餘裕]
  S[Windows 系統計數器] --> H
  H --> D[調度規則]
  D -->|CPU 配額、核心、I/O 優先權| C
  C -->|下一輪觀測| S
```

| 位置 | 功能 |
|---|---|
| [probe.py](guardian/probe.py) | 固定時槽，記錄準時、逾期、跳過和無法觀測的時間 |
| [multires_scheduler.py](guardian/multires_scheduler.py) | 將量測值換算為壓力與餘裕 |
| [daemon_mr.py](guardian/daemon_mr.py) | 決定整組工具的 CPU 上限 |
| [winjob.py](guardian/winjob.py) | 套用與查詢 Windows Job Object 設定 |
| [variant.py](docs/capstone/final/variant.py) | 示範模式的改良規則與長停頓保護 |
| [demo.py](docs/capstone/showtime/demo.py) | 四組對照、記錄取樣資料與本機網頁 |

## 執行方式

只想看計數原理，可執行以下測試。測試時鐘只影響載入的獨立探針模組。

```sh
python -m pip install pytest
python -m pytest -q tests/test_probe_slots.py
```

實機探針可用 `python -I guardian/probe.py` 單獨執行，按 Ctrl+C 停止。Windows 上的 `python evidence/probe_trial.py` 會在獨立探針中注入休眠並使用 256 MiB 緩衝區，輸出到本機的 `evidence/local_trial.json`。環境負載會影響結果。

**進階現場示範會啟動真正的 Claude Code 與背景負載。** 使用已登入 Claude Code 的 Windows 11 測試機、Python 3.13、Chrome，先預留約 15 GiB 可承諾記憶體並儲存其他工作。示範可能使用帳號額度，並在本機產生暫存檔與紀錄。建議使用無空格的專案路徑。執行 `python -B docs/capstone/showtime/demo.py`，按 Ctrl+C 結束。僅驗算數據不需執行此步。

## 版本範圍

`v1.0-capstone` 是公開研究快照的版本號。它包含 V8 系列核心、改良示範與後續固定時槽探針。報告第五版是文件版次。動態並行候選與其他研發分支沒有併入此控制器。原始對話、私人資料庫、機器設定與未完成的對照均未發佈。
