# Bản lưu AI-WAF 3 nhãn (Benign, SQLi, XSS)

> **Báo cáo cũ.** Số liệu bên dưới thuộc phiên bản 3 nhãn với 4.483 mẫu test.
> Khi chấm phiên bản 7 nhãn, xem [ML_7_LABELS.md](ML_7_LABELS.md) và [bảng so sánh trên validation](model_comparison.csv).

Sinh bởi `testing/full_report.py`. Python 3.12.3, Linux.

## 1. Model trên tập test giữ riêng

4483 mẫu giữ riêng (chia theo variant_group), accuracy 99.60%.

| Lớp | Precision | Recall | F1 | ROC-AUC | FPR (một-với-phần-còn-lại) |
|---|---|---|---|---|---|
| Benign | 99.29% | 99.96% | 99.63% | 0.99973 | 0.81% |
| SQLi | 100.00% | 98.87% | 99.43% | 0.99979 | 0.00% |
| XSS | 99.83% | 100.00% | 99.92% | 1.00000 | 0.03% |

Confusion matrix (hàng: thật, cột: dự đoán)

|  | Benign | SQLi | XSS |
|---|---|---|---|
| Benign | 2394 | 0 | 1 |
| SQLi | 17 | 1483 | 0 |
| XSS | 0 | 0 | 588 |

## 2. False Positive trên dữ liệu sạch khó (cả hệ thống)

| Nhóm | Số mẫu | FPR chặn | FPR gắn cờ |
|---|---|---|---|
| apostrophe | 8 | 0.00% | 0.00% |
| sql_english | 8 | 0.00% | 12.50% |
| code | 8 | 0.00% | 0.00% |
| html | 8 | 62.50% | 62.50% |
| vietnamese | 8 | 0.00% | 0.00% |
| tổng | 40 | 12.50% | 15.00% |

Các ca bị chặn nhầm:
- `<p class="note">Hello</p>` (Blocked)
- `<a href="https://example.com">Home</a>` (Blocked)
- `<img src="cat.png" alt="a cat">` (Blocked)
- `<ul><li>One</li><li>Two</li></ul>` (Blocked)
- `<script src="/static/app.js"></script>` (Blocked)

## 3. Chống lẩn tránh

| Bộ (từ evaluate_waf.py) | Mẫu | Recall chặn | FPR chặn |
|---|---|---|---|
| test_sample | 400 | 100.00% | 1.00% |
| redteam | 942 | 92.63% | 10.06% |
| evasion_double_url | 400 | 100.00% | 1.00% |
| evasion_base64 | 400 | 94.50% | 0.00% |
| evasion_html_entity | 400 | 100.00% | 0.50% |
| evasion_unicode_escape | 400 | 100.00% | 0.00% |
| evasion_sql_comment | 400 | 100.00% | 1.00% |

Kỹ thuật ngoài phạm vi decoder: chặn 11/12. Không bị chặn:
- `1 AnD 1 LIKE 1` (Monitored)

## 4. Độ trễ

| Engine, 1 luồng (ms) | p50 | p95 | p99 |
|---|---|---|---|
| Chỉ phát hiện | 5.9 | 6.9 | 7.6 |
| Phát hiện + XAI | 6.6 | 22.1 | 23.8 |

## 5. Chịu tải qua HTTP

| Đồng thời | Request | Req/s | p50 ms | p95 ms | Lỗi |
|---|---|---|---|---|---|
| 1 | 300 | 74 | 9 | 25 | 0 |
| 10 | 300 | 68 | 115 | 305 | 0 |
| 50 | 300 | 66 | 679 | 856 | 0 |

## 6. Giới hạn của các số đo

- Bộ sạch khó do người phát triển tự viết, cỡ nhỏ: mỗi mẫu đổi FPR khoảng 2,5 điểm phần trăm.
- Bộ mã hóa ở mục 3 khớp với decoder; Red Team đã được xem khi phát triển, không còn mù.
- Chịu tải dùng máy chủ phát triển Werkzeug, client và server chung tiến trình; không phải năng lực production.
