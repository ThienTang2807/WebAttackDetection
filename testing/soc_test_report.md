# Biên bản kiểm thử chức năng SOC

## Phạm vi kiểm thử

`testing/test_soc.py` kiểm tra:

- Quy tắc ưu tiên theo nhãn và confidence, cùng validate giá trị không hợp lệ.
- Ghi sự kiện qua API database hiện tại, redaction và metadata trong application log.
- Cảnh báo metadata-only và việc bỏ qua nhãn Benign.
- Thống kê từ schema cũ, giữ trạng thái đã lưu nếu có, và đọc lịch sử vượt giới hạn mặc định 100 hàng.
- Hành vi khi backend chưa có API cập nhật trạng thái và khi API đó khả dụng.

`testing/test_app.py` kiểm tra API/giao diện với predictor giả. Predictor giả chỉ kiểm tra luồng tích hợp, không đo chất lượng mô hình.

## Kết quả

Lệnh dự kiến để chạy:

```powershell
python -m pytest testing/test_app.py testing/test_soc.py -q
```

Chưa chạy lệnh này sau khi bổ sung `testing/test_soc.py`; vì vậy chưa ghi số test passed. Biên bản trước trong checkout ghi 21 passed nhưng file test SOC khi đó không có trong workspace hiện tại, nên kết quả đó chưa được xác minh lại.

## Giới hạn tích hợp

- Backend hiện chỉ lưu payload, label và confidence; `event_id` chưa được trả về và metadata SOC chưa được lưu trong SQLite.
- Backend chưa có `update_alert_status()`, nên test xác nhận `update_alert()` trả `False` rõ ràng khi thiếu API.
- Test redaction chỉ kiểm tra một số trường dạng `key=value`, không chứng minh che được JSON hoặc mọi dữ liệu cá nhân.
- Chưa có bằng chứng về độ chính xác model, benchmark Red Team, alert đến SIEM hoặc khả năng chịu tải.
