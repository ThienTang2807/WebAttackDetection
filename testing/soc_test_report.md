# Biên bản kiểm thử SOC

## Phạm vi

Kiểm thử SOC bao gồm phân loại ưu tiên, ghi event và alert log, redaction, truy vấn lịch sử, thống kê, giải thích action, gom alert thành incident, tải playbook, xem chi tiết cảnh báo và chuyển trạng thái analyst. Full suite còn gồm API, model, preprocessing, dashboard và migration database.

## Kết quả tích hợp hiện tại

- Kết quả full suite do Tăng Thiện báo lại: **131/131 passed**.
- Không ghi thời gian chạy hoặc phiên bản môi trường vì thông báo kết quả không kèm các thông tin đó.

## Chức năng SOC đã được tích hợp

- Web engine và SQLite hỗ trợ các nhãn Benign, SQLi, XSS, CMDi, PathTraversal, SSTI và XXE.
- `GET /ui/events/<id>` trả event, giải thích action, trace giải mã và playbook tương ứng.
- `GET /ui/incidents` trả các alert được gom theo IP trong cửa sổ 5 phút.
- Dashboard có trạng thái Đã xem, Đã xử lý và Báo nhầm. Route cập nhật dùng session và CSRF; backend chỉ cho phép các transition được khai báo.
- `soc/soc_playbook.json` theo schema `cwe`, `mitre`, `steps` và có playbook cho sáu loại tấn công.
- Kiểm tra riêng `{{7*7}}` trên engine hiện tại: nhãn SSTI, confidence 0.9999, risk 85/Critical, action Blocked. Dấu `{{` được tính là corroboration theo policy hiện tại.

## Giới hạn khi đọc kết quả

- Risk score là điểm heuristic triage, không phải xác suất khai thác. Severity và action được tính theo các điều kiện khác nhau.
- `src_ip` có thể do client khai báo; nhóm incident chỉ hỗ trợ triage, không tự xác nhận attribution.
- MITRE/CWE trong playbook là mapping hướng dẫn, không chứng minh cuộc tấn công thành công.
- Kết quả test lab không chứng minh hiệu năng production hoặc khả năng phát hiện trên traffic thật.
