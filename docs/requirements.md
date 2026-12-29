# Yêu cầu hệ thống

## Chức năng
1. Nhập URL/payload (tối đa 4096 ký tự) qua web hoặc API.
2. Phân loại 7 nhãn: Benign, SQLi, XSS, CMDi, PathTraversal, SSTI, XXE; kèm độ tin cậy của nhãn và xác suất tấn công.
3. Lưu và xem lịch sử, thống kê theo nhãn.
4. Cảnh báo khi phát hiện tấn công (module SOC).
5. Đăng nhập analyst cho giao diện; API key cho client và JWT cho API SOC.
6. Allow / Monitor / Block; middleware chặn request cho ứng dụng Flask được bảo vệ.
7. Chi tiết cảnh báo (lý do, trace giải mã, playbook, MITRE/CWE), nhóm cảnh báo theo IP, cập nhật trạng thái (đã xem, đã xử lý, báo nhầm).

## Luồng người dùng
Nhập dữ liệu → Phân tích → Xem kết quả → Xem lịch sử.

## Ngoài phạm vi
Triển khai production (HTTPS, WSGI, rate limit dùng chung), phân quyền nhiều vai trò, loại tấn công ngoài 7 nhãn trên.

## Nghiệm thu
- Chạy được theo README trên môi trường sạch.
- Kết quả đến từ model đã huấn luyện.
- Payload hiển thị được escape; dữ liệu nhạy cảm được che.
- Có kiểm thử đầu-cuối cho đủ 7 nhãn và input lỗi.
