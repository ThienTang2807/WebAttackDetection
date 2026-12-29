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
| Phân tích | `obfuscation_depth`, `inference_ms`, `attack_probability` | Độ sâu giải mã, thời gian suy luận, 1 − P(Benign) |

Payload trong SQLite được `database.redact()` che một số trường bí mật dạng `key=value`. Logger `soc.events` ghi JSON Lines vào `soc_events.jsonl` cùng thư mục database; log có metadata và `payload_sha256`, không ghi payload thô. `GET /api/soc/events?format=cef` xuất sự kiện không Benign ở dạng CEF.

## API và trạng thái hiện có

- `GET /api/soc/events` trả tối đa 500 sự kiện cùng thống kê.
- `PATCH /api/soc/events/<id>` (analyst, JWT) nhận `reviewed`, `resolved` hoặc `false_positive`.
- Chuyển trạng thái: `open → reviewed | resolved | false_positive`, `reviewed → resolved | false_positive`. Benign không cập nhật.
- Giao diện (session + CSRF): `GET /ui/events`, `GET /ui/events/<id>`, `GET /ui/incidents`, `POST /ui/events/<id>/status`.
- "Báo nhầm" chỉ ghi nhận đánh giá của analyst; không tự đổi nhãn, ngưỡng hay huấn luyện lại.

## Nhãn và confidence

Nhãn: `Benign`, `SQLi`, `XSS`, `CMDi`, `PathTraversal`, `SSTI`, `XXE`. `confidence` là xác suất của nhãn đã lưu;
`attack_probability` = 1 − P(Benign) quyết định action và risk. Cả hai `null` khi chặn bằng rule.
Bản ghi cũ không có `attack_probability`; khi đó `confidence` chính là xác suất tấn công.
Rule mạnh quyết định loại; riêng XML có DTD chỉ khớp X004 thì model đặt nhãn (vẫn chặn).

## Quy tắc ưu tiên và mức độ

| Nhãn | Confidence | Ưu tiên SOC | Trạng thái ban đầu |
|---|---:|---|---|
| Benign | hợp lệ | INFO | not_applicable |
| 6 loại tấn công | null hoặc < 0,60 | REVIEW | open |
| 6 loại tấn công | từ 0,60 đến < 0,85 | NORMAL | open |
| 6 loại tấn công | ≥ 0,85 | HIGH | open |

`priority` sắp thứ tự xem xét, không phải xác suất thiệt hại. `severity` là điểm triage heuristic trong `engine/risk.py`; `action` trong `engine/hybrid.py` phụ thuộc rule, block threshold và corroboration. Do đó Critical không tự đồng nghĩa với Blocked.

Theo `engine_config.json`, `block_threshold=0.9649`. `{{7*7}}` được phân loại SSTI với confidence 0.9999,
risk 85/Critical và action Blocked. Dấu `{{` hiện được tính là syntax corroboration trong `engine/hybrid.py`.

Red team 942 ca có 9 ca Critical/Monitored với xác suất tấn công dưới 0.9649: RT-00071 (0.9636), RT-00189 (0.9542),
RT-00234 (0.9616), RT-00251 (0.9367), RT-00259 (0.9604), RT-00260 (0.9602), RT-00279 (0.9595), RT-00395 (0.9630),
RT-00537 (0.9612). Chính sách chặn chưa đổi. Số đo tham khảo (số bị chặn: Benign / tấn công):

| Phương án | Red team (318 / 624) | Validation (3390 / 3546) |
|---|---|---|
| Hiện tại (0.9649) | 19 / 525 | 95 / 2674 |
| Hạ ngưỡng 0.935 | 23 / 539 | 99 / 2743 |
| Thêm `../`, `{{…}}`, `${…}` vào corroboration | 19 / 525 | 95 / 2900 |

## Phần SOC đã tích hợp

`soc.event_analysis.correlate_alerts(events, window_seconds=300)` gom alert không Benign cùng IP trong cửa sổ 5 phút; kết quả giữ event con để giao diện có thể mở chi tiết. Hàm ưu tiên `src_ip`, fallback sang `peer_ip`. Vì `src_ip` có thể do người dùng khai báo trong demo, incident chỉ hỗ trợ triage, không tự xác nhận attribution hoặc là căn cứ chặn. Tab SOC hiển thị kết quả qua `GET /ui/incidents`.

`soc.event_analysis.explain_decision(event, block_threshold)` tạo lời giải thích cho action đã lưu; cần truyền ngưỡng đang nạp từ `engine_config.json`. Hàm phân biệt model thấp ngưỡng với trường hợp model đạt ngưỡng nhưng thiếu corroboration, và không xem risk score là xác suất.

Chi tiết cảnh báo nạp playbook từ `soc/soc_playbook.json` (hoặc đường dẫn trong `WAF_PLAYBOOK`), dạng
`{"<nhãn>": {"cwe": "…", "mitre": [{"id": "…", "name": "…"}], "steps": ["…"]}}`.
Mã MITRE là mapping tham khảo, không chứng minh tấn công thành công.

## Giới hạn

- Redaction hiện tại không phải DLP tổng quát; chưa đảm bảo che mọi JSON, header nhiều dòng hoặc bí danh trường.
- `src_ip` khai báo không phải bằng chứng tin cậy; đối chiếu `peer_ip` và log hạ tầng trước khi quy kết.
- Test dùng code và dữ liệu lab; không chứng minh alert đến SIEM, hiệu năng production hoặc độ chính xác trên traffic thật.
