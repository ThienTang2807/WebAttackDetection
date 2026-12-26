# Yêu cầu hệ thống (bản nháp, chờ nhóm chốt)

## Chức năng
1. Nhập URL/payload (tối đa 4096 ký tự) qua web hoặc API.
2. Phân loại Benign / SQLi / XSS, kèm độ tin cậy nếu model hỗ trợ.
3. Lưu và xem lịch sử, thống kê theo nhãn.
4. Cảnh báo khi phát hiện tấn công (module SOC).

## Luồng người dùng
Nhập dữ liệu → Phân tích → Xem kết quả → Xem lịch sử.

## Ngoài phạm vi
Chặn lưu lượng thật (WAF inline), đăng nhập/phân quyền, loại tấn công khác.

## Nghiệm thu
- Chạy được theo README trên môi trường sạch.
- Kết quả đến từ model đã huấn luyện.
- Payload hiển thị được escape; dữ liệu nhạy cảm được che.
- Có kiểm thử đầu-cuối cho Benign, SQLi, XSS và input lỗi.
