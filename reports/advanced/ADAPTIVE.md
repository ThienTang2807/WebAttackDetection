# Adaptive Ensemble cho 7 nhãn

**Thử nghiệm nội bộ.** Khi kiểm tra chéo quy tắc kết hợp, Adaptive Ensemble giảm 8 báo nhầm
và 2 lần bỏ sót so với Logistic Regression (LR) trên cùng 6.924 mẫu. Macro F1 tăng từ 96,35%
lên 96,66%. SVM chạy riêng đạt Macro F1 cao hơn, song bỏ sót 76 tấn công.

Nhóm vẫn dùng LR `d3dd4eec` cho `predict()` và giữ nguyên cấu hình web. Để thử bản mới, xem
[hướng dẫn chạy](../../machine_learning/README.md#thử-adaptive-ensemble).

## Cách dự đoán

1. LR dự đoán 7 xác suất. Nếu xác suất cao nhất đạt **80%** trở lên, trả về kết quả của LR.
2. Với các mẫu còn lại, gọi Linear SVM đã hiệu chỉnh xác suất. Ghép theo đúng thứ tự nhãn
   rồi tính xác suất từng lớp bằng **35% LR + 65% SVM**.
3. Nếu LR cảnh báo tấn công mà kết quả kết hợp lại chọn Benign, chỉ cho phép đổi thành
   Benign khi SVM gán xác suất Benign **từ 90%**. Nếu chưa đạt, giữ nguyên phân bố của LR.

Ngưỡng 80% điều khiển việc gọi SVM. Ngưỡng 90% kiểm soát việc hủy cảnh báo.
Cả hai đều độc lập với các ngưỡng giám sát và chặn của web.

## So sánh trên validation

| Mô hình | Macro F1 | Recall TB 6 lớp tấn công | Báo nhầm / 3.390 mẫu hợp lệ | Bỏ sót / 3.534 tấn công | Mẫu qua SVM |
|---|---:|---:|---:|---:|---:|
| LR | 96,35% | 97,55% | 94 (2,77%) | 31 | 0 |
| SVM hiệu chỉnh | 97,38% | 96,09% | 35 (1,03%) | 76 | 6.924 |
| Kết hợp ban đầu | 96,37% | 96,49% | 71 (2,09%) | 48 | 398 |
| **Adaptive Ensemble** | **96,66%** | **97,69%** | **86 (2,54%)** | **29** | **306** |

Bỏ sót là tấn công được gán Benign. Nhầm giữa hai nhãn tấn công vẫn ảnh hưởng đến Macro F1
và recall từng lớp. So với LR, recall SQLi giữ ở 99,47% và recall XSS tăng từ 98,80% lên
99,14%. Xem [bảng số liệu từng lớp](adaptive_validation.csv).

## Phương pháp và giới hạn

- Dùng [manifest gốc](../../machine_learning/models/split_manifest.csv) và seed 2026. SVM dùng
  69.088 mẫu sau tăng cường từ tập train. Hiệu chỉnh sigmoid trên 3 phần chia theo
  `variant_group`. Mỗi phần có TF-IDF và bộ chuẩn hóa đặc trưng riêng.
- Loại 12 mẫu validation có chuỗi đã chuẩn hóa trùng với tập train sau tăng cường.
  Còn 6.924 mẫu thuộc 1.818 nhóm. Cả bốn dòng trong bảng dùng cùng tập này.
- Giữ cố định LR và SVM. Chia validation thành 5 phần theo nhóm. Mỗi lần chọn ngưỡng
  và trọng số trên 4 phần, chấm phần còn lại. Bảng trên gộp dự đoán của cả 5 phần được giữ lại.
  Khi chấm ngoại tuyến, chương trình tính sẵn cả hai ma trận xác suất. Cột cuối đếm số mẫu
  mà quy tắc sẽ chuyển qua SVM.
- Thử 10 ngưỡng và 4 trọng số, cùng phương án chỉ dùng LR. Trên phần chọn tham số, tỷ lệ
  gọi SVM tối đa 15%, tỷ lệ báo nhầm không tăng, recall SQLi, XSS và recall trung bình
  6 lớp tấn công được giảm tối đa 0,5 điểm phần trăm so với LR. Điểm chọn gồm 50% Macro F1,
  40% recall trung bình 6 lớp tấn công và 10% tỷ lệ nhận đúng Benign. Trong phạm vi 0,0005
  điểm so với phương án cao nhất, ưu tiên ít gọi SVM hơn.
- Sau khi thấy bản kết hợp ban đầu bỏ sót 48 ca, nhóm thử thêm ngưỡng 90% và loại các
  phương án làm tăng số ca bỏ sót trên phần chọn tham số. Vì đã dùng validation để cải tiến
  quy tắc, các số liệu này mang tính thăm dò. Cần đánh giá độc lập trước khi thay model.
  Thí nghiệm không dùng test để chọn hoặc chấm mô hình, không chạy lại bộ kín hay Red Team.
  Kết quả bộ kín của LR chỉ áp dụng cho LR.

## Chi phí dự đoán

Chọn lại ngưỡng và trọng số trên toàn bộ validation đã lọc để lưu
[cấu hình thử nghiệm](../../machine_learning/adaptive_models/policy.json).
Cấu hình này thực sự chuyển 351/6.924 mẫu (5,07%) qua SVM. Con số 306 trong bảng trên
đến từ 5 lần chọn ngưỡng riêng khi kiểm tra chéo.

| Mô hình | Trung bình | Trung vị | Phân vị 95 |
|---|---:|---:|---:|
| LR | 3,99 ms | 3,75 ms | 5,77 ms |
| SVM hiệu chỉnh | 10,33 ms | 10,14 ms | 13,68 ms |
| Adaptive Ensemble | 4,53 ms | 3,91 ms | 7,19 ms |

Đo `predict_proba` từng mẫu sau 8 lượt khởi động cho mỗi mô hình, luân phiên thứ tự
trên cùng 512 mẫu. Thời gian phụ thuộc máy và không bao gồm HTTP, luật WAF hay giải thích.
Xem [cấu hình từng phần và thời gian đo](adaptive_run.json) và
[mã nguồn thí nghiệm](../../machine_learning/train_adaptive.py).
