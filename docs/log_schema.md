# Schema log và phân tích SOC

## Luồng ghi nhận sự kiện

`backend/routes.py::process()` gọi bộ phát hiện, tạo `request_id` và `session_id`, rồi chuyển nhãn, confidence và metadata cho `soc.logging.record_analysis()`. Hàm này gọi `backend.database.save()` để lưu lịch sử và ghi log SOC. Sau đó route phát alert qua `soc.alert.send_alert()`.

SQLite mặc định nằm ở `instance/history.db`. Bảng `analysis_history` có các trường lõi `id`, `created_at`, `payload`, `label`, `confidence`; các cột SOC được thêm khi khởi tạo database cũ:

| Nhóm | Cột | Ý nghĩa |
|---|---|---|
| Tương quan | `request_id`, `session_id` | Mã request và phiên ứng dụng |
| Trạng thái | `status`, `priority`, `alert_status`, `reviewed_by` | Trạng thái xử lý, thứ tự ưu tiên và analyst cập nhật |
| Ngữ cảnh | `src_ip`, `peer_ip`, `user_agent`, `http_method`, `endpoint` | IP khai báo, IP kết nối app nhìn thấy và thông tin request |
| Quyết định | `action`, `severity`, `risk_score`, `detection_source`, `techniques` | Hành động WAF, mức độ, điểm rủi ro, nguồn và kỹ thuật khớp |
| Phân tích | `obfuscation_depth`, `inference_ms` | Độ sâu giải mã và thời gian suy luận |

Payload trong SQLite được `database.redact()` che một số trường bí mật dạng `key=value`. Logger `soc.events` ghi JSON Lines vào `soc_events.jsonl` cùng thư mục database; log có metadata và `payload_sha256`, không ghi payload thô. `GET /api/soc/events?format=cef` xuất sự kiện không Benign ở dạng CEF.

## API và trạng thái hiện có

- `GET /api/soc/events` trả tối đa 500 sự kiện cùng thống kê.
- `PATCH /api/soc/events/<id>` đã có trong `backend/routes.py`; yêu cầu analyst auth và nhận `{"alert_status":"reviewed"}` hoặc `resolved`.
- Hiện backend chỉ cho phép `open → reviewed`, `open → resolved`, `reviewed → resolved`. Chưa có trạng thái `false_positive` và dashboard chưa có nút cập nhật trạng thái.
- `GET /ui/events` hiện chỉ trả lịch sử cho giao diện. Việc mở chi tiết cảnh báo và gọi PATCH từ web cần phối hợp với Tăng Thiện.

## Quy tắc ưu tiên và mức độ

| Nhãn | Confidence | Ưu tiên SOC | Trạng thái ban đầu |
|---|---:|---|---|
| Benign | hợp lệ | INFO | not_applicable |
| SQLi/XSS | null hoặc < 0,60 | REVIEW | open |
| SQLi/XSS | từ 0,60 đến < 0,85 | NORMAL | open |
| SQLi/XSS | ≥ 0,85 | HIGH | open |

`priority` sắp thứ tự xem xét, không phải xác suất thiệt hại. `severity` là điểm triage heuristic trong `engine/risk.py`; `action` trong `engine/hybrid.py` phụ thuộc rule, block threshold và corroboration. Do đó Critical không tự đồng nghĩa với Blocked.

Theo `engine_config.json` hiện tại, `block_threshold=0.9649`. Kiểm tra riêng `{{7*7}}` cho nhãn SQLi, confidence 1.0, risk 85/Critical, action Monitored và không có matched technique; engine monitor vì thiếu corroboration. Mã web hiện chỉ chọn nhãn Benign, SQLi, XSS, chưa có nhãn SSTI.

Chạy lại 942 ca có 9 trường hợp Critical/Monitored có confidence dưới 0.9649: RT-00071 (0.9636), RT-00189 (0.9542), RT-00234 (0.9616), RT-00251 (0.9367), RT-00259 (0.9604), RT-00260 (0.9602), RT-00279 (0.9595), RT-00395 (0.9630), RT-00537 (0.9612). Không đổi policy chặn khi chưa thống nhất với Tăng Thiện.

## Phần SOC có thể tích hợp

`soc.event_analysis.correlate_alerts(events, window_seconds=300)` gom alert không Benign cùng IP trong cửa sổ 5 phút; kết quả giữ event con để giao diện có thể mở chi tiết. Hàm ưu tiên `src_ip`, fallback sang `peer_ip`. Vì `src_ip` có thể do người dùng khai báo trong demo, incident chỉ hỗ trợ triage, không tự xác nhận attribution hoặc là căn cứ chặn. Giao diện/API cần gọi hàm này khi tích hợp.

`soc.event_analysis.explain_decision(event, block_threshold)` tạo lời giải thích cho action đã lưu; cần truyền ngưỡng đang nạp từ `engine_config.json`. Hàm phân biệt model thấp ngưỡng với trường hợp model đạt ngưỡng nhưng thiếu corroboration, và không xem risk score là xác suất.

Playbook sáu loại tấn công và MITRE/CWE do nhóm cung cấp trong `D:\Thi\Học Máy\soc_playbook.json`. Việc nạp playbook vào chi tiết cảnh báo thuộc phần tích hợp giao diện/backend; mã MITRE là mapping tham khảo, không chứng minh tấn công thành công.

## Giới hạn

- Redaction hiện tại không phải DLP tổng quát; chưa đảm bảo che mọi JSON, header nhiều dòng hoặc bí danh trường.
- `src_ip` khai báo không phải bằng chứng tin cậy; đối chiếu `peer_ip` và log hạ tầng trước khi quy kết.
- Test dùng code và dữ liệu lab; không chứng minh alert đến SIEM, hiệu năng production hoặc độ chính xác trên traffic thật.
