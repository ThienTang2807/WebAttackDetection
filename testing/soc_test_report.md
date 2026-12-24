# Biên bản kiểm thử chức năng SOC

## Phạm vi

Các test trong `testing/test_soc.py` kiểm tra quy tắc ưu tiên, validate đầu vào, lưu metadata và redaction, metadata-only alert, chuyển trạng thái và thống kê. `testing/test_app.py` kiểm tra API/giao diện với predictor giả. Predictor giả chỉ kiểm tra luồng tích hợp, không đo chất lượng mô hình.

## Kết quả lần chạy

<!-- SOC_TEST_RESULTS:BEGIN -->
Lệnh `python -m pytest testing/test_app.py testing/test_soc.py -q` hoàn tất với **21 passed in 0.69s**. Kết quả gồm test API/giao diện với predictor giả và test SOC; không đo độ chính xác model. Môi trường chạy: Python 3.12 trên Windows, thời gian do pytest báo.
<!-- SOC_TEST_RESULTS:END -->

## Bằng chứng và giới hạn

- Kiểm thử SQLite dùng database tạm trong thư mục pytest.
- Test redaction chỉ xác nhận một số trường ở dạng `key=value`; không chứng minh che được JSON hoặc mọi dữ liệu cá nhân.
- Test alert xác nhận payload không xuất hiện trong Python warning log.
- Test API dùng predictor giả. Chưa có bằng chứng về độ chính xác của model, benchmark 942 ca red team, alert đến SIEM hoặc khả năng chịu tải.
- Kết quả trên đây chỉ được cập nhật sau khi lệnh pytest chạy xong; không điền số liệu dự kiến.
