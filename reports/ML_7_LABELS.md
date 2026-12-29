# Phân loại 7 nhãn cho bộ dữ liệu mở rộng

Model đã chốt là **Logistic Regression**. Macro F1 trên test nội bộ đạt **94.17%**. Tỷ lệ báo nhầm Benign là **4.84%**.

Báo cáo đánh giá hàm `predict`. Các quyết định chặn của web còn phụ thuộc vào luật và chính sách WAF.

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

Tập huấn luyện sau tăng cường có 69,088 dòng. Mỗi nhóm biến thể nằm trọn trong một tập. Xem [danh sách mẫu theo tập](../machine_learning/models/split_manifest.csv).

## So sánh trên validation

Cả 7 mô hình dùng chung 6,936 mẫu validation, TF-IDF ký tự và 20 đặc trưng thủ công. Điểm tổng hợp gồm 50% Macro F1, 40% recall trung bình của 6 loại tấn công và 10% tỷ lệ nhận đúng Benign.

| Mô hình | Vòng | Accuracy | Macro F1 | Recall 6 loại tấn công | FPR Benign | Điểm | p50 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | Ban đầu | 97.82% | 96.36% | 97.55% | 2.77% | 0.96922 | 2.81 |
| Extra Trees | Ban đầu | 97.03% | 95.57% | 95.54% | 2.86% | 0.95716 | 35.70 |
| Complement Naive Bayes | Ban đầu | 85.14% | 80.57% | 98.21% | 28.94% | 0.86675 | 2.87 |
| Soft Voting (LR+ET) | Ban đầu | 97.95% | 96.60% | 97.38% | 2.33% | 0.97018 | 13.46 |
| Decision Tree | Bổ sung | 88.97% | 84.94% | 86.85% | 15.37% | 0.85673 | 1.08 |
| Random Forest | Bổ sung | 95.73% | 93.22% | 91.88% | 3.98% | 0.92967 | 49.25 |
| Calibrated Linear SVM | Bổ sung | 98.28% | 97.39% | 96.09% | 1.03% | 0.97025 | 11.05 |

Ở vòng đầu, Logistic Regression và Soft Voting chênh nhau dưới 0,002 điểm. Theo tiêu chí đặt trước, nhóm chọn Logistic Regression vì thời gian dự đoán trung vị thấp hơn. Ba thuật toán bổ sung chỉ dùng để đối chiếu sau khi chốt model. SVM được hiệu chỉnh sigmoid bằng 3 fold tách theo nhóm trong tập train.

Trong bảng đầy đủ, **Calibrated Linear SVM** đạt Macro F1 cao nhất (97.39%) với tỷ lệ báo nhầm Benign 1.03%. Các phép đo bổ sung chỉ dùng validation. Model kiểm thử kín vẫn là Logistic Regression.

![So sánh các mô hình trên validation](model_comparison.png)

Xem [bảng đầy đủ, gồm recall từng loại tấn công](model_comparison.csv).

## Nhận diện XXE trên validation

| Phương pháp | Đúng | Báo nhầm | Bỏ sót | Precision | Recall | F1 | Recall trung bình theo nhóm XXE |
|---|---:|---:|---:|---:|---:|---:|---:|
| model | 104 | 2 | 2 | 98.11% | 98.11% | 98.11% | 99.35% |
| rule | 99 | 1 | 7 | 99.00% | 93.40% | 96.12% | 95.55% |

Luật đối chiếu nhận diện khai báo thực thể ngoài, DTD ngoài, XInclude và tham chiếu thực thể lặp. Mọi lớp khác XXE đều tính là âm tính. Cột cuối cho mỗi nhóm XXE cùng trọng số, dù số biến thể khác nhau.

Chỉ có 10 nhóm XXE trên validation. 461 trong 531 mẫu XXE của bộ gốc do nhóm tự tạo. Kết quả có thể phụ thuộc khuôn sinh.

## Kết quả test nội bộ

![Ma trận nhầm lẫn](confusion_matrix.png)

Xem [chỉ số từng nhãn](evaluation_report.csv) và [hướng dẫn chạy](../machine_learning/README.md).

## Bộ kiểm thử kín

Thống kê tổng hợp do Đức Hoàng cung cấp sau một lần chạy bộ kín trên model `d3dd4eec`. Nhóm giữ nguyên model, ngưỡng quyết định và bộ đặc trưng sau lần chạy này.

| Chỉ số | Kết quả |
|---|---:|
| Độ chính xác phân loại 7 nhãn trên 641 ca | 89.1% |
| Tấn công bị phân loại là Benign | 38/439 (8.66%) |
| Mẫu Benign bị báo là tấn công | 16/202 (7.92%) |
| Lớp có kết quả thấp nhất theo nhóm kiểm thử | SQLi (76.5%) |

Độ chính xác 7 nhãn tính cả lỗi nhầm loại tấn công. Hai tỷ lệ bỏ sót và báo nhầm chỉ xét ranh giới giữa tấn công và Benign. Xem [số liệu nhóm cung cấp](sealed_summary.json) và [quy mô bộ kín](../testing/sealed_test_manifest.json).

SHA-256 của model `d3dd4eecb6860db29a010b1450fb1174f5a2f4f5249a90a4cde01d34d55b7d25`
