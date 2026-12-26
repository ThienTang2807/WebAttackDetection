# Biên bản kiểm thử chức năng SOC

## Phạm vi kiểm thử

`testing/test_soc.py` kiểm tra quy tắc ưu tiên, validate nhãn/confidence, ghi sự kiện và metadata, redaction, cảnh báo không chứa payload, thống kê từ schema cũ/mới, migration database cũ, chuyển trạng thái cảnh báo và lưu metadata qua route.

`testing/test_app.py` kiểm tra API/giao diện với predictor giả. `testing/test_ml.py` kiểm tra model thật qua API/form của Flask test client, prediction từ tiến trình mới và các kiểm tra dữ liệu ML. `testing/feature_test.py` kiểm tra preprocessing và feature extraction.

## Kết quả lần kiểm tra hiện tại

- `python -m pytest -q testing/test_app.py testing/test_soc.py`: **31 passed in 2.24s** với Python 3.12.10.
- `python -m pytest -q`: **62 passed in 9.88s** với Python 3.12.10, pytest 8.4.2 và `scikit-learn==1.8.0` trong virtualenv tạm. Python cài sẵn thiếu scikit-learn; virtualenv chỉ dùng cho lần xác minh này.

Predictor thật được kiểm tra trong pytest, Flask test client, tiến trình mới và smoke test HTTP loopback trên `127.0.0.1` với database tạm. Ba ca Benign/SQLi/XSS đều trả HTTP 200 và nhãn mong đợi; không gửi request ra ngoài máy.

## Kết quả và giới hạn

- Metadata `request_id`, `session_id`, `status`, `priority` và `alert_status` được lưu; migration database cũ và ID sự kiện được kiểm tra.
- Quy tắc chuyển trạng thái `open → reviewed`, `open → resolved`, `reviewed → resolved` được kiểm tra; chuyển trạng thái sai và bản ghi Benign bị từ chối.
- Cảnh báo chỉ ghi metadata, không ghi payload thô.
- Chưa có route hoặc giao diện để người vận hành đổi trạng thái cảnh báo; hiện mới có API nội bộ database.
- Redaction chỉ che một số trường dạng `key=value`; không chứng minh che được JSON hoặc mọi dữ liệu cá nhân.
- Test không chứng minh alert đến SIEM, khả năng chịu tải hay độ chính xác ngoài các bộ dữ liệu đã kiểm tra.
