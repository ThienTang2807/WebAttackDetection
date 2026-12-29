# AI-WAF + SOC + XAI: tài liệu nâng cấp và bảo vệ

## Kiến trúc
```
Request -> Rate limit -> Auth -> Validate
   -> Anti-Evasion (giải mã đệ quy <= 8 lớp, chuẩn hóa comment)
   -> Whitelist hẹp -> Signature mạnh --(khớp)--> Block (fast path)
                              \--> Logistic Regression 7 nhãn
   -> Policy Allow/Monitor/Block -> Risk score -> XAI
   -> SQLite + JSON Lines + CEF export -> Analyst (xem, reviewed, resolved, false_positive)
```
## Cấu trúc thư mục
```
preprocessing/  preprocessing.py (Anti-Evasion), feature_extraction.py (20 đặc trưng)
engine/         hybrid.py, rules.py, risk.py, explain.py            [mới]
security/       auth.py, ratelimit.py, middleware.py                [mới]
soc/            logging.py, alert.py, event_analysis.py, events.py  [events mới]
backend/        routes.py, detection.py, database.py
machine_learning/  train, evaluate, models/engine_config.json
testing/        test_upgrade.py, evaluate_waf.py                    [mới]
demo_protected_app.py                                               [mới]
```
## Kết quả (một máy, 1 CPU; số chi tiết: reports/waf_evaluation.json, before_after.csv)
| Bộ dữ liệu | Cũ: recall / FPR | Mới (Block): recall / FPR |
|---|---|---|
| Test sample (400) | 100% / 1,5% | 100% / 1,0% |
| Red Team (942) | 88,6% / **7,6%** | 92,6% / **10,1%** |
| Base64 | 0% / 0% | 94,5% / 0% |
| Unicode escape | 64% / 0% | 100% / 0% |
| SQL comment | 99,5% / 11,5% | 100% / 1,0% |
| Double URL | 99,5% / 1,5% | 100% / 1,0% |

Toàn bộ test giữ riêng: macro-F1 0,9940 -> 0,9966; FPR 0,71% -> 0,04% (model argmax).
Độ trễ phát hiện p50: khoảng 23 ms -> 6 ms; giải thích tốn thêm khoảng 20 ms khi có cảnh báo.

## Điều phải nói thật khi bảo vệ
1. FPR trên Red Team TĂNG (7,6% -> 10,1%). Phần lớn (28/32 ca bị chặn nhầm ở một lần phân tích
   trước lần train cuối) đến từ ML, không phải rule. Dữ liệu Benign có 68% là tự sinh theo khuôn.
2. Red Team không còn mù: đã được xem khi phát triển (cả bản cũ lẫn bản này).
3. Bộ lẩn tránh được sinh bằng đúng các kỹ thuật decoder hỗ trợ, nên chỉ chứng minh decoder
   hoạt động, không chứng minh chống được kỹ thuật lạ.
4. Test accuracy ~99,6% nhưng Red Team thấp hơn: đó là khoảng cách tổng quát hóa.
5. Risk score là heuristic do nhóm đặt, không phải mô hình học được.
6. Occlusion/sufficiency là xấp xỉ cục bộ (họ LIME), không phải SHAP. Stacking dùng TF-IDF fit
   trên toàn train trước khi chia fold meta (không chạm validation/test).
7. Chưa đo ablation của obfuscation_depth; augmentation cân bằng giữa các lớp nên nó được kỳ vọng
   ít ảnh hưởng tới ML, vai trò chính là ở risk score.
8. DOM XSS xảy ra ở trình duyệt; phần sau '#' không tới server. Rule chỉ nhận dấu hiệu sink/source.
9. Rate limit nằm trong bộ nhớ (1 tiến trình). Sau reverse proxy phải cấu hình ProxyFix.
10. Middleware chưa soi file upload, phần lớn header, và response.

## Câu hỏi hội đồng hay hỏi
- *Vì sao không cắt bỏ phần sau `--`?* Kẻ tấn công sẽ giấu payload sau đó (xuống dòng, ngữ cảnh khác).
- *Vì sao mã hóa không đồng nghĩa tấn công?* Mọi lớp đều được augment mã hóa; trước khi làm vậy,
  Benign viết bằng `\uXXXX` bị báo nhầm khoảng 10%.
- *Vì sao từ `sleep` không bị chặn?* Không có cú pháp thoát ngữ cảnh và không khớp rule: chỉ Monitor.
- *Chọn model thế nào?* 7 ứng viên, luật chọn trên validation; test không dùng để chọn.
- *IP giả lập có tin được không?* Không. Lưu riêng src_ip (khai báo) và peer_ip (TCP thật).
- *Dùng WAF này thay ModSecurity được không?* Chưa; đây là lớp bổ sung, vá lỗ hổng vẫn cần
  prepared statement và output encoding.

## Hướng phát triển
1. Thu thập bộ Benign thật (log tìm kiếm, form tiếng Việt) và train lại: đây là việc giá trị nhất.
2. Người ngoài nhóm viết bộ kiểm thử mù mới; so sánh với ModSecurity CRS trên cùng bộ.
3. Ablation: bỏ từng nhóm (rule, TF-IDF, đặc trưng thủ công, augmentation).
4. Adaptive Ensemble (LR + Linear SVM hiệu chỉnh): hiện là **thử nghiệm**, web không dùng. Trên validation,
   kiểm tra chéo cho Macro F1 96,35% -> 96,66%, nhưng số liệu mang tính thăm dò. Model chính vẫn là
   Logistic Regression (`d3dd4eec`) vì kết quả bộ kín chỉ áp dụng cho LR. Cần đánh giá độc lập trước khi
   thay model. Chi tiết: [ADAPTIVE.md](../reports/advanced/ADAPTIVE.md).
