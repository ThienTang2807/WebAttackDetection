# Đặc tả tiền xử lý và đặc trưng

Phụ trách: Văn Khánh. Tài liệu này mô tả `preprocessing/preprocessing.py` và `preprocessing/feature_extraction.py`. Mọi thay đổi định dạng vector cần thông báo cho Bảo Quốc (train/inference) và Tăng Thiện (backend).

## 1. Giao diện

| Hàm | Đầu vào | Đầu ra | Dùng ở đâu |
|---|---|---|---|
| `preprocess(payload)` | `str` | `Preprocessed(original, decoded, text, squashed, depth, layers, inline_comments, truncated)` | nội bộ, kiểm tra lỗi giải mã |
| `transform(payload)` | `str` | `str` đã chuẩn hóa (`text`) | **train và inference đều dùng hàm này** |
| `decoding_trace(payload)` | `str` | `list[dict]` từng bước giải mã | hiển thị khi demo |
| `extract_features(payload)` | `str` | `dict[str, float]` | phân tích, debug |
| `to_vector(payload)` | `str` | `list[float]`, theo thứ tự `FEATURE_NAMES` | đầu vào model |

Chuỗi không phải `str` gây `TypeError`. Chuỗi rỗng cho vector toàn 0, không lỗi chia cho 0.

`Preprocessed.decode_rounds` là thuộc tính (property) trả về `depth`, giữ lại để tương thích tên cũ.

## 2. Tiền xử lý (Anti-Evasion Engine)

Mục tiêu: bóc các lớp mã hóa mà kẻ tấn công dùng để né bộ lọc, rồi chuẩn hóa về một chuỗi thống nhất cho ML.

Thứ tự áp dụng:

1. **Giữ bản gốc** vào `original`. Các đặc trưng đếm mã hóa (`pct_encoded`, `html_entity`, `escape`) tính trên bản gốc này.
2. **Giải mã đệ quy**, lặp tối đa `MAX_DECODE_ROUNDS = 8` vòng. Mỗi vòng áp dụng lần lượt 6 bộ giải mã:

   | Thứ tự | Lớp | Xử lý |
   |---|---|---|
   | 1 | `url` | Giải mã `%xx` (`urllib.parse.unquote`) |
   | 2 | `html_entity` | Giải entity `&#nn;`, `&#xhh;`, `&name;` (bắt buộc có `;`) |
   | 3 | `unicode_escape` | `\uXXXX`, `%uXXXX`, `\xNN` |
   | 4 | `sql_hex` | Chuỗi `0x...` dạng hex → văn bản ASCII in được |
   | 5 | `unicode_nfkc` | Chuẩn hóa Unicode NFKC (gộp ký tự tương đương) |
   | 6 | `base64` | Bóc Base64 **chỉ khi** kết quả trông giống mã tấn công (có thẻ HTML, `javascript:`, `union select`, `sleep(`, tautology…) để tránh giải nhầm token/ID |

   `depth` = số vòng **thực sự làm chuỗi thay đổi**. Dừng sớm khi một vòng không còn gì để giải. `layers` ghi lại các kỹ thuật đã bóc theo thứ tự. Nếu còn mã hóa sau 8 vòng thì `truncated = True`.
3. **Xóa ký tự vô hình** (null, zero-width, BOM).
4. **Xử lý comment SQL**:
   - `/* ... */` và `/*!50000 ... */` được chuẩn hóa. Riêng `/*! ... */` (MySQL vẫn thực thi) được mở nội dung ra.
   - `--` và `#` **giữ nguyên** — cắt bỏ phần sau chúng sẽ cho kẻ tấn công chỗ giấu payload.
5. **Gộp khoảng trắng**: mọi chuỗi khoảng trắng thành một dấu cách, cắt đầu cuối.

Các chuỗi đầu ra:

- `decoded`: đã giải mã, **còn** comment. Dùng để đếm `comment_count`.
- `text`: chuẩn hóa cho ML, comment khối → một dấu cách. **Đây là chuỗi mà đặc trưng được tính trên đó.**
- `squashed`: comment khối bị **xóa hẳn** (bắt mẹo `UN/**/ION`), dùng cho luật (rule) phía SOC.

Không làm:

- Không đổi chữ hoa/thường. Dữ liệu HttpParamsDataset toàn chữ thường (xem `docs/data_dictionary.md`, mục 7), nên đặc trưng dùng so khớp không phân biệt hoa thường để tránh mô hình học theo chữ hoa.
- Không đổi `+` thành khoảng trắng. Trong SQL, `+` thường là toán tử nối chuỗi.
- Không xóa ký tự đặc biệt. Đây là tín hiệu quan trọng của SQLi/XSS.

Giới hạn 8 vòng chặn "decoding bomb" (payload mã hóa lồng vô hạn). Đặc trưng `obfuscation_depth` và cờ `truncated` giúp model hoặc người phân tích nhận ra payload mã hóa nhiều lớp.

## 3. Đặc trưng

Vector có **20 chiều**, theo đúng thứ tự dưới đây. Tính trên chuỗi đã chuẩn hóa (`text`), trừ các đặc trưng đếm mã hóa (15, 16, 19) tính trên **chuỗi gốc** và các đặc trưng độ sâu (17, 18, 20) lấy từ kết quả giải mã.

| # | Tên | Ý nghĩa | Kiểu / khoảng |
|---|---|---|---|
| 1 | `length` | Số ký tự của `text` | số nguyên ≥ 0 |
| 2 | `num_tokens` | Số cụm cách nhau bởi khoảng trắng | số nguyên ≥ 0 |
| 3 | `digit_ratio` | Tỷ lệ chữ số trên tổng ký tự | 0..1 |
| 4 | `upper_ratio` | Tỷ lệ chữ hoa trên tổng chữ cái | 0..1 |
| 5 | `special_ratio` | Tỷ lệ ký tự đặc biệt (`'"<>();-#/*=%&\|`\{}[]:`) | 0..1 |
| 6 | `quote_count` | Số dấu nháy đơn và kép | số nguyên ≥ 0 |
| 7 | `paren_count` | Số dấu ngoặc `(` và `)` | số nguyên ≥ 0 |
| 8 | `comment_count` | Số lần xuất hiện `--`, `/*`, `#` (đếm trên `decoded`) | số nguyên ≥ 0 |
| 9 | `semicolon_count` | Số dấu `;` | số nguyên ≥ 0 |
| 10 | `has_html_tag` | Có thẻ HTML dạng `<tag ...>` hoặc `</tag>` | 0 hoặc 1 |
| 11 | `has_tautology` | Có dạng `' or 'x'='x` hoặc `and ... =` | 0 hoặc 1 |
| 12 | `has_js_scheme` | Có `javascript:` | 0 hoặc 1 |
| 13 | `sql_keyword_hits` | Số từ khóa SQL có mặt (xem bên dưới) | 0..19 |
| 14 | `xss_keyword_hits` | Số từ khóa XSS có mặt (xem bên dưới) | 0..12 |
| 15 | `pct_encoded_count` | Số chuỗi `%xx` trong **chuỗi gốc** | số nguyên ≥ 0 |
| 16 | `html_entity_count` | Số entity `&name;`, `&#nn;`, `&#xhh;` trong **chuỗi gốc** | số nguyên ≥ 0 |
| 17 | `obfuscation_depth` | Số vòng giải mã thực tế (`depth`) | 0..8 |
| 18 | `base64_layers` | Số lớp Base64 đã bóc được | số nguyên ≥ 0 |
| 19 | `escape_count` | Số chuỗi `\uXXXX`, `%uXXXX`, `\xNN` trong **chuỗi gốc** | số nguyên ≥ 0 |
| 20 | `inline_comment_count` | Số comment khối `/* ... */` tìm thấy | số nguyên ≥ 0 |

Từ khóa SQL: `select, union, insert, update, delete, drop, from, where, sleep, benchmark, waitfor, information_schema, substr, concat, group_concat, order by, having, load_file, exec`.

Từ khóa XSS: `script, onerror, onload, onclick, onmouseover, alert, javascript:, iframe, svg, img, document.cookie, eval`.

Mỗi từ khóa tính một lần (có hoặc không), không đếm số lần. Đặc trưng 13 và 14 là tổng số từ khóa khác nhau có mặt.

## 4. Lưu ý khi dùng

- Đây là đặc trưng **gợi ý**, không phải quy tắc kết luận. Ví dụ `from` hay `select` có thể xuất hiện trong câu văn bình thường. Model học trọng số, không dùng một đặc trưng riêng lẻ để kết luận.
- Đặc trưng 13, 14 và 11 có thể bị lừa bằng cách viết khác (inline comment, mã hóa, viết hoa). Anti-Evasion Engine (mục 2) giảm bớt, nhưng vẫn cần bộ red team độc lập để kiểm tra.
- Không dùng `sample_type`, `source` hay `variant_group` làm đặc trưng (xem `docs/data_dictionary.md`). Các cột này chỉ dùng để thống kê và chia dữ liệu.
- TF-IDF và n-gram (nhiệm vụ 5) chưa có trong tài liệu này. Nếu dùng, vectorizer phải được fit trên tập train và lưu cùng model. Không fit lại khi dự đoán. Việc này phối hợp với Bảo Quốc.

## 5. Kiểm thử

- `testing/feature_test.py`: 20 test cho giải mã URL và HTML, giới hạn vòng, khoảng trắng, chuỗi rỗng, kiểu đầu vào sai, đặc trưng tautology, thẻ HTML, `javascript:`, và giới hạn tỷ lệ 0..1.
- Chạy: `python -m pytest testing/feature_test.py`.
- Đã chạy thử trên 2000 dòng đầu của `dataset/raw/sqli_payloads.csv`: không lỗi, độ dài vector đúng 20.

## 6. Việc còn lại

- Chưa có số liệu so sánh có/không có giải mã nhiều lớp, cần chạy bằng model của Bảo Quốc để tránh tự tạo số liệu.

---

Sơ đồ luồng tiền xử lý: xem `docs/preprocessing_flow.png`.
