# Bản lưu Machine Learning 3 nhãn · Bảo Quốc

> **Bản cũ v1** chỉ đánh giá Benign, SQLi và XSS. Xem [báo cáo 7 nhãn hiện tại](ML_7_LABELS.md).

## Kết quả bàn giao

Đã tạo train.py, predict.py, evaluate.py và pipeline thật tại machine_learning/models/best_model.pkl. Backend tự import predict; đã kiểm tra Python, form web và POST /api/analyze bằng model thật. Không cần sửa backend/routes.py hoặc backend/detection.py.

- Model cuối: **Extra Trees**, 200 cây, class_weight="balanced".
- Đầu vào: TF-IDF ký tự 2–5 gram + đúng 17 đặc trưng Văn Khánh. Cả vectorizer, scaler và classifier nằm trong file model.
- Seed: 2026. Dữ liệu raw gốc giữ nguyên; Red Team không tham gia fit hoặc chọn model.
- Kiểm thử: **44 passed**; pip check không có dependency hỏng.
- HTTP thật và thao tác trực tiếp trên web đều nhận đúng Benign, SQLi, XSS. Kết quả HTTP: api_smoke_results.json.
- Lệnh tái lập model cuối: `python machine_learning/train.py --compare --augment`.
- Sau đó: `python machine_learning/evaluate.py` và `python testing/run_redteam.py --update-report`.

## Dữ liệu và chống rò rỉ

| Tập | Dòng gốc | Nhóm | Benign | SQLi | XSS |
|---|---:|---:|---:|---:|---:|
| train | 13448 | 4083 | 7187 | 4500 | 1761 |
| validation | 4483 | 1360 | 2396 | 1500 | 587 |
| test | 4483 | 1359 | 2395 | 1500 | 588 |

Chia theo variant_group bằng StratifiedGroupKFold; các tập không giao nhau về nhóm, ID hoặc payload tuyệt đối. Vectorizer/scaler chỉ fit train. Không dùng source, sample_type, ID, nhóm hay nhãn làm đặc trưng.

Tăng cường thành 33,954 dòng train bằng quote/quote_plus từ chính mẫu train, giữ nguyên 4.083 nhóm cha. Không thêm mẫu từ validation, test hoặc Red Team. SVM được hiệu chỉnh sigmoid theo 3 fold nhóm bên trong train, mỗi fold có preprocessing riêng.

Bản baseline Logistic Regression được huấn luyện và kiểm tra API trước khi lập báo cáo. Sau đó so sánh đủ 5 mô hình; Complement NB dùng sample_weight balanced vì không có class_weight.

## So sánh và chọn model

Chọn theo validation: 0,50 × Macro F1 + 0,20 × Recall SQLi + 0,20 × Recall XSS + 0,10 × (1 − Benign FPR). Accuracy chỉ để tham khảo. Không refit trên validation/test. Khi bằng điểm, ưu tiên Macro F1.

| Thử nghiệm | Model | Macro F1 | Recall SQLi | Recall XSS | Benign FPR | Điểm chọn |
|---|---|---:|---:|---:|---:|---:|
| baseline | Logistic Regression | 98.1964% | 98.0000% | 98.8075% | 1.2104% | 0.983387 |
| baseline | Random Forest | 99.0557% | 98.2000% | 98.8075% | 0.4591% | 0.988835 |
| baseline | Extra Trees | 99.1168% | 98.0667% | 99.1482% | 0.4174% | 0.989596 |
| baseline | Complement Naive Bayes | 92.7009% | 98.4667% | 99.6593% | 12.8965% | 0.946860 |
| baseline | Calibrated Linear SVM | 97.9418% | 97.8000% | 97.6150% | 1.0851% | 0.979454 |
| url_augmentation | Logistic Regression | 97.6801% | 98.3333% | 98.6371% | 2.4207% | 0.979921 |
| url_augmentation | Random Forest | 99.2004% | 98.6667% | 98.9779% | 0.5008% | 0.990790 |
| url_augmentation | Extra Trees | 99.2727% | 98.8000% | 98.9779% | 0.4174% | 0.991502 |
| url_augmentation | Complement Naive Bayes | 91.5516% | 98.3333% | 99.6593% | 15.1503% | 0.938593 |
| url_augmentation | Calibrated Linear SVM | 97.9321% | 97.7333% | 97.6150% | 1.0851% | 0.979272 |

Điểm validation của Extra Trees tăng từ 0,989596 lên 0,991502 sau tăng cường, nên chọn bản mới. Quyết định và toàn bộ số liệu nằm trong augmentation_decision.json / augmentation_comparison.csv. Bản trên Git chỉ kèm model cuối.

![So sánh validation](model_comparison.png)

## Đánh giá model cuối trên test

| Lớp | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| Benign | 99.3732% | 99.2902% | 99.3317% | 2395 |
| SQLi | 98.9340% | 99.0000% | 98.9670% | 1500 |
| XSS | 99.8302% | 100.0000% | 99.9150% | 588 |
| macro avg | 99.3791% | 99.4301% | 99.4046% | 4483 |
| weighted avg | 99.2862% | 99.2862% | 99.2862% | 4483 |

Accuracy: 99.2862%; Macro F1: 99.4046%; Benign FPR: 0.7098%.

![Confusion matrix test](confusion_matrix.png)

Bản mới tăng recall SQLi trên test từ 97,53% lên 99,00%, nhưng Benign FPR tăng từ 0,084% lên 0,710%. Đây là đánh đổi quan sát sau khi chọn bằng validation, không dùng để chọn ngược lại model.

## Red Team: 942 ca độc lập với dữ liệu train

| Chỉ số | Trước tăng cường | Model cuối |
|---|---:|---:|
| Accuracy | 88.11% | 89.92% |
| SQLi recall | 70.83% | 77.56% |
| XSS recall | 99.68% | 99.68% |
| Tấn công bị dự đoán Benign | 92/624 | 71/624 |
| Benign bị báo tấn công | 20/318 | 24/318 |
| Nhầm SQLi ↔ XSS | 0 | 0 |

Macro F1 Red Team tính từ từng dự đoán: **89.8567%**. Model cuối còn bỏ sót 70 SQLi và 1 XSS; 24 Benign bị báo tấn công (15 SQLi, 9 XSS).

| Nhóm lỗi | Loại mẫu | Kết quả | Số ca |
|---|---|---|---:|
| Benign | false_positive_corpus | false_positive | 21 |
| Benign | full_url | false_positive | 1 |
| Benign | sql_keywords | false_positive | 1 |
| Benign | web_keywords | false_positive | 1 |
| SQLi | boolean_based | false_negative | 22 |
| SQLi | comment_truncation | false_negative | 7 |
| SQLi | operator_variation | false_negative | 1 |
| SQLi | other | false_negative | 27 |
| SQLi | short_payload | false_negative | 1 |
| SQLi | stacked_queries | false_negative | 12 |
| XSS | html_tag | false_negative | 1 |

Chi tiết từng ca: ../testing/redteam_results.csv. Tổng hợp có model hash: ../testing/redteam_summary.json. Báo cáo Đức Hoàng đã cập nhật phần kết quả: ../docs/pentest_report.md.

## Phân tích và giới hạn

- SQLi khó vẫn là điểm yếu chính. Các nhóm boolean_based, other, stacked_queries và comment_truncation cần thêm dữ liệu độc lập có kiểm tra nhãn; sample_type hiện được gán tự động nên chỉ dùng để gợi ý rà soát.
- Benign chứa dấu nháy, từ khóa SQL hoặc HTML hợp lệ dễ bị báo nhầm. Cần thu thập thêm mẫu hợp lệ thực tế có đồng ý sử dụng, đa dạng nguồn và ngữ cảnh; không sao chép các ca Red Team vào train.
- Ca XSS còn sót RT-00405 chỉ có thẻ SVG đơn lẻ. Giữ nguyên nhãn benchmark để báo cáo trung thực; đề nghị nhóm rà soát khả năng thực thi theo ngữ cảnh trước khi thay nhãn ở một phiên bản dataset mới.
- Cải tiến đã thực hiện: biến thể mã hóa URL sinh riêng từ train; giữ nguyên quy tắc không đổi dấu cộng thành khoảng trắng trong preprocessing và giữ nguyên 17 đặc trưng. Giảm 21 ca bỏ sót nhưng tăng 4 cảnh báo nhầm trên Red Team.
- Thử nghiệm tăng cường được đề xuất sau khi xem lỗi Red Team ban đầu. Vì vậy lần chạy sau là kiểm thử hồi quy; test/Red Team đã được xem trước đó, không được quảng bá là một lần đánh giá mù mới. Cần bộ kiểm thử độc lập mới trước khi tuyên bố khả năng tổng quát hóa.
- Chênh lệch giữa điểm test nội bộ và Red Team cho thấy ảnh hưởng của nguồn dữ liệu/khuôn sinh. Không xem Macro F1 nội bộ cao là bảo đảm phát hiện mọi tấn công.
- Confidence Extra Trees là trung bình xác suất lá của các cây, chưa hiệu chỉnh trên dữ liệu vận hành. Không diễn giải 100% là cam kết đúng.
- Giới hạn giải mã vẫn là 3 vòng; không có ngữ cảnh HTTP/DOM/database đầy đủ. Model này hỗ trợ phân tích, không thay thế truy vấn tham số hóa và escape đầu ra.

## Tệp và tái lập

- Hướng dẫn đầy đủ: ../machine_learning/README.md.
- requirements.txt khai báo thư viện; requirements-lock.txt lưu môi trường đã chạy.
- training_metadata.json lưu seed, phiên bản, 17 đặc trưng, augmentation và hash; split_manifest.csv cố định mẫu của từng tập.
- SHA-256 model cuối: `a9803899539bcd07d84899eb40f18bf3cb6e4a451d47adab1c774e36314376f2`.
- evaluate.py từ chối nếu hash model, raw data hoặc manifest không khớp.
- Mọi payload chỉ được xử lý như chuỗi. Giao diện escape payload, không thực thi SQL/JavaScript của mẫu.
