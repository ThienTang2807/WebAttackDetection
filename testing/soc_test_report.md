# Biên bản kiểm thử SOC

## Phạm vi

Kiểm thử SOC bao gồm phân loại ưu tiên, ghi sự kiện, redaction, alert log, đọc lịch sử, chuyển trạng thái backend hiện có, gom nhóm alert và giải thích khác biệt giữa risk/severity/action. Full suite gồm các test API, model, preprocessing, dashboard và nâng cấp database.

## Kết quả lần chạy hiện tại

- Lệnh: `python -m pytest -q`
- Kết quả: **91 passed in 20.30s**.
- Môi trường: Python 3.12.10, pytest 9.2.0, scikit-learn 1.8.0 trong virtualenv tạm ngoài repo, cài theo `requirements.txt`.
- `py_compile` cho module Python liên quan và `node --check frontend/static/soc.js` đều thành công.

## Kết quả phân tích

- API hiện có `PATCH /api/soc/events/<id>` hỗ trợ `reviewed` và `resolved`. Transition được kiểm thử: `open → reviewed`, `open → resolved`, `reviewed → resolved`; Benign không cập nhật trạng thái.
- `soc.event_analysis.correlate_alerts()` gom alert không Benign cùng IP trong cửa sổ 5 phút, trả cả event con. `src_ip` có thể do client khai báo; kết quả là gợi ý triage, không phải xác nhận attribution.
- `soc.event_analysis.explain_decision()` phân biệt confidence thấp hơn block threshold với trường hợp confidence đạt threshold nhưng thiếu corroboration; severity Critical không bị hiểu thành xác suất khai thác.
- Chạy lại `testing/redteam_cases.csv`: **9/942** ca Critical/Monitored có confidence dưới ngưỡng `0.9649`: RT-00071 (0.9636), RT-00189 (0.9542), RT-00234 (0.9616), RT-00251 (0.9367), RT-00259 (0.9604), RT-00260 (0.9602), RT-00279 (0.9595), RT-00395 (0.9630), RT-00537 (0.9612).
- Chạy riêng `{{7*7}}`: label SQLi, confidence 1.0, risk 85/Critical, action Monitored, source ML, không có matched technique. Engine monitor vì thiếu corroboration; nhãn SSTI chưa có trong web engine.

## Cần tích hợp với Tăng Thiện

- Dùng `explain_decision(event, block_threshold)` và `correlate_alerts(events)` trong route/giao diện; phần này chưa được nối vào `backend`/`frontend`.
- Nút **Đã xem / Đã xử lý** cần gọi API PATCH hiện có. Nút **Báo nhầm** cần Thiện bổ sung trạng thái `false_positive` ở backend/database và API trước khi giao diện gửi trạng thái này.
- Playbook sáu loại và hiển thị MITRE/CWE cần được tích hợp vào chi tiết cảnh báo từ file `D:\Thi\Học Máy\soc_playbook.json`.
- Policy chặn chưa đổi. Cần thống nhất với Thiện trước khi đổi ngưỡng hoặc cách corroboration vì thay đổi có thể làm tăng false positive.

## Giới hạn

- Engine web hiện chỉ phát nhãn Benign, SQLi, XSS; CMDi, PathTraversal, SSTI và XXE chưa được tích hợp vào detector.
- `src_ip` do request khai báo có thể không đáng tin; kiểm tra `peer_ip` và log hạ tầng trước khi quy kết.
- Test lab không chứng minh alert tới SIEM, hiệu năng production, redaction tổng quát hoặc độ chính xác trên traffic thật.

## Cập nhật sau tích hợp

Các mục "Cần tích hợp" và giới hạn 3 nhãn ở trên đã được xử lý: web dùng đủ 7 nhãn, chi tiết cảnh báo nối
`explain_decision`/`correlate_alerts`, có trạng thái `false_positive`. Số liệu chạy phía trên là của lần chạy trước.
Playbook trong repo là bản soạn tạm, chờ đối chiếu với file của nhóm. Policy chặn chưa đổi.
