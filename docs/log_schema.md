# Schema log và cảnh báo SOC

## Schema SQLite và luồng ghi sự kiện

Bảng `analysis_history`: `id`, `created_at`, `payload` (đã che), `label`, `confidence`, `request_id`, `session_id`, `status`, `priority`, `alert_status`. Database cũ được tự thêm cột khi khởi động.

- `database.save()` trả `event_id`.
- Route gọi `record_analysis()`, sau đó `send_alert()` với `event_id`, `request_id`, `session_id`.
- `update_alert_status()` chỉ cho phép `open → reviewed`, `open → resolved`, `reviewed → resolved`.
- Chưa có route hoặc giao diện để người dùng đổi trạng thái cảnh báo.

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
