# Phân loại 7 nhãn cho bộ dữ liệu mở rộng

Model được chọn là **Logistic Regression**. Macro F1 trên test đạt **94.17%**. Tỷ lệ báo nhầm Benign là **4.84%**.

Kết quả dành cho hàm predict trên dữ liệu nội bộ. Bộ kiểm thử kín và chính sách chặn của web được đánh giá riêng.

## Số mẫu và nhóm biến thể

| Nhãn | Train (mẫu / nhóm) | Validation | Test |
|---|---:|---:|---:|
| Benign | 10170 / 1997 | 3390 / 666 | 3390 / 665 |
| SQLi | 4500 / 1239 | 1500 / 413 | 1500 / 412 |
| XSS | 1761 / 936 | 588 / 313 | 587 / 311 |
| CMDi | 1207 / 74 | 402 / 24 | 402 / 25 |
| PathTraversal | 2250 / 1105 | 750 / 369 | 750 / 368 |
| SSTI | 601 / 83 | 200 / 29 | 201 / 30 |
| XXE | 318 / 35 | 106 / 10 | 107 / 11 |

Sau tăng cường, tập fit có 69088 dòng. Các mẫu cùng nhóm nằm trong cùng một tập.

## Chọn model trên validation

| Model | Macro F1 | Recall trung bình 6 lớp tấn công | FPR Benign | Điểm chọn | p50 (ms) |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 96.36% | 97.55% | 2.77% | 0.96922 | 2.81 |
| Extra Trees | 95.57% | 95.54% | 2.86% | 0.95716 | 35.7 |
| Complement Naive Bayes | 80.57% | 98.21% | 28.94% | 0.86675 | 2.87 |
| Soft Voting (LR+ET) | 96.60% | 97.38% | 2.33% | 0.97018 | 13.46 |

## Nhận diện XXE trên validation

| Phương pháp | Đúng | Báo nhầm | Bỏ sót | Precision | Recall | F1 | Recall trung bình theo nhóm XXE |
|---|---:|---:|---:|---:|---:|---:|---:|
| model | 104 | 2 | 2 | 98.11% | 98.11% | 98.11% | 99.35% |
| rule | 99 | 1 | 7 | 99.00% | 93.40% | 96.12% | 95.55% |

Luật đối chiếu nhận diện khai báo thực thể ngoài, DTD ngoài, XInclude và tham chiếu thực thể lặp. Mọi lớp khác XXE đều tính là âm tính. Cột cuối cho mỗi nhóm XXE cùng trọng số, dù số biến thể khác nhau.

Chỉ có 10 nhóm XXE trên validation. 461 trong 531 mẫu XXE của bộ gốc do nhóm tự tạo. Kết quả có thể phụ thuộc khuôn sinh.

## Kết quả test

![Ma trận nhầm lẫn](confusion_matrix.png)

Xem [chỉ số từng nhãn](evaluation_report.csv) và [hướng dẫn chạy](../machine_learning/README.md).

SHA-256 của model `d3dd4eecb6860db29a010b1450fb1174f5a2f4f5249a90a4cde01d34d55b7d25`
