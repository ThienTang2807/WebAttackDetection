# Schema log và cảnh báo SOC

## Trạng thái trong checkout hiện tại

Tài liệu này tách schema SQLite đang chạy khỏi các trường SOC cần bổ sung. Trong checkout hiện tại, `backend/database.py` tạo bảng `analysis_history` với các trường:

| Trường | Kiểu | Ý nghĩa |
|---|---|---|
| `id` | integer | Khóa chính tăng dần |
| `created_at` | text UTC | Thời gian do SQLite tạo |
| `payload` | text | Payload đã che một số giá trị dạng `key=value` |
| `label` | text | `Benign`, `SQLi` hoặc `XSS` |
| `confidence` | real/null | Confidence do model trả về |

`backend.database.save(path, payload, label, confidence)` chỉ lưu các trường payload, label và confidence; hàm chưa trả `event_id`. `backend.database.history(path, limit=100)` nhận giới hạn số nguyên và trả tối đa 100 hàng theo mặc định.

## Hành vi SOC hiện tại

- `soc.logging.record_analysis()` dùng đúng API `save()` hiện tại. Hàm tính mức ưu tiên, lưu bản ghi cơ bản và ghi `request_id`/`session_id` cùng nhãn, mức ưu tiên vào application log. Hai mã tương quan, `status`, `priority` và `alert_status` chưa được lưu vào SQLite; `event_id` trả về là `null` cho tới khi backend trả ID.
- `backend.routes.process()` hiện gọi trực tiếp `database.save()` và `detection.alert()`; route chưa gọi `record_analysis()`. Việc nối route với API SOC thuộc phần tích hợp backend của Tăng Thiện.
- `soc.event_analysis.analyze_history()` yêu cầu các hàng qua API `history()` bằng giới hạn SQLite tối đa, để tổng hợp toàn bộ lịch sử hiện có.
- Nếu hàng lịch sử thiếu `priority` hoặc `alert_status`, SOC suy ra mức ưu tiên và trạng thái ban đầu theo nhãn/confidence. Nếu hàng đã có các trường này, SOC giữ nguyên trạng thái đã lưu.
- `soc.alert.send_alert()` chỉ ghi metadata, không ghi payload thô.
- `soc.logging.update_alert()` trả `False` và ghi cảnh báo khi backend chưa cung cấp `update_alert_status()`. Khi backend có API đó, SOC chuyển tiếp yêu cầu cập nhật.

## Schema SOC cần thống nhất với backend

Để lưu đầy đủ sự kiện theo thiết kế, backend cần bổ sung các trường sau vào `analysis_history` và migrate database cũ an toàn:

| Trường | Kiểu đề xuất | Ý nghĩa |
|---|---|---|
| `request_id` | text | Mã tương quan của HTTP request |
| `session_id` | text | Mã tương quan phiên |
| `status` | text | Trạng thái xử lý dự đoán, ban đầu là `completed` |
| `priority` | text | `INFO`, `REVIEW`, `NORMAL` hoặc `HIGH` |
| `alert_status` | text | `not_applicable`, `open`, `reviewed` hoặc `resolved` |

API backend cần nhận các trường SOC khi lưu, trả `id` vừa tạo và cung cấp thao tác cập nhật trạng thái có kiểm tra chuyển trạng thái hợp lệ. Tăng Thiện phụ trách `backend/database.py`; schema và API này cần được thống nhất trước khi coi lưu metadata hoặc cập nhật trạng thái là đã hoàn tất.

## Quy tắc ưu tiên hàng đợi

| Nhãn | Confidence | Ưu tiên | Trạng thái ban đầu | Cách hiểu |
|---|---:|---|---|---|
| Benign | mọi giá trị hợp lệ | INFO | not_applicable | Không phát cảnh báo |
| SQLi hoặc XSS | null hoặc < 0,60 | REVIEW | open | Yêu cầu xem lại nhãn có confidence thấp |
| SQLi hoặc XSS | từ 0,60 đến < 0,85 | NORMAL | open | Đưa vào hàng đợi xử lý thông thường |
| SQLi hoặc XSS | ≥ 0,85 | HIGH | open | Đưa lên trước trong hàng đợi xử lý |

Confidence là mức tin cậy của model đối với nhãn. `priority` chỉ sắp thứ tự xem xét; nó không đo xác suất khai thác, mức độ ảnh hưởng hay thiệt hại.

## Bảo vệ dữ liệu và giới hạn

- Câu SQL trong backend dùng tham số; template Jinja giữ autoescape khi hiển thị payload.
- Database che các key như `password`, `token`, `cookie` và `api_key` ở dạng `key=value`. Quy tắc hiện tại không che đầy đủ JSON, header nhiều dòng, dữ liệu mã hóa hoặc bí danh trường; không coi đây là DLP tổng quát.
- Alert log không chứa payload. `request_id` và `session_id` là mã tương quan, không phải danh tính người dùng.
- Thống kê chỉ mô tả các bản ghi đã lưu; không đại diện cho precision, recall hay lưu lượng production.
