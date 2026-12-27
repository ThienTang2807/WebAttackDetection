# Data dictionary: dữ liệu thô SQLi / XSS / Benign

Phụ trách: Đức Hoàng. **Schema này là đề xuất**, cần Văn Khánh, Bảo Quốc và Tăng Thiện xác nhận trước khi tích hợp.

## 1. Các file

| File | Số dòng | Dùng để |
|---|---|---|
| `dataset/raw/sqli_payloads.csv` | 7 500 | Huấn luyện |
| `dataset/raw/xss_payloads.csv` | 2 936 | Huấn luyện |
| `dataset/raw/benign_payloads.csv` | 11 978 | Huấn luyện |
| `testing/redteam_cases.csv` | 942 (318 Benign, 312 SQLi, 312 XSS) | **Chỉ để kiểm thử, không huấn luyện** |
| `dataset/raw/build_stats.json` | | Thống kê chi tiết của lần tạo |

Tạo lại toàn bộ (Python 3.9 trở lên, không cần cài thư viện, cần mạng ở lần đầu):

```
python dataset/build_raw_dataset.py
```

Nguồn khóa theo commit và seed cố định (2026), nên chạy lại cho ra file giống hệt.

## 2. Cách đọc

```python
import pandas as pd
df = pd.read_csv("dataset/raw/sqli_payloads.csv", dtype=str, keep_default_na=False)
```

- Mã hóa UTF-8, mọi ô đều có dấu ngoặc kép, xuống dòng kiểu `\n`.
- `keep_default_na=False` để ô `notes` trống không bị đổi thành NaN.
- **Không mở bằng Excel rồi lưu lại.** Một số payload bắt đầu bằng `=`, `+`, `-`, `@` nên Excel sẽ hiểu là công thức và làm hỏng dữ liệu.
- Phần mềm diệt virus có thể cảnh báo vì file chứa chuỗi tấn công. Đây là văn bản, không phải mã thực thi.

## 3. Các cột

| Cột | Ý nghĩa | Giá trị |
|---|---|---|
| `id` | Mã bản ghi, duy nhất trong file | `SQL-00001`, `XSS-00001`, `BEN-00001` |
| `payload` | Chuỗi **gốc**, chưa decode, chưa đổi chữ hoa/thường | văn bản |
| `label` | Nhãn | `Benign`, `SQLi`, `XSS` |
| `sample_type` | Loại mẫu | xem mục 4 |
| `input_form` | Giá trị đơn lẻ hay URL | `payload`, `url` |
| `encoding` | Kiểu mã hóa nhận ra trong chuỗi | `none`, `url`, `html`, `js`, hoặc ghép bằng `+` |
| `variant_group` | Nhóm biến thể: các mẫu chỉ khác số, chuỗi ngẫu nhiên, dấu nháy, ngoặc hoặc lớp mã hóa | `sqli-…`, `xss-…`, `benign-…` |
| `source` | Nguồn | xem mục 5 |
| `source_ref` | File nguồn và commit | `đường/dẫn@commit` |
| `notes` | Ghi chú | có thể trống |

`redteam_cases.csv` giống như trên, chỉ khác `id` thành `case_id` (`RT-00001`) và `label` thành `expected_label`.

> **Gửi Bảo Quốc:** hãy chia train/validation/test **theo `variant_group`** (ví dụ `StratifiedGroupKFold`), không chia ngẫu nhiên từng dòng. SQLi có 7 500 dòng nhưng chỉ 2 064 nhóm, chia ngẫu nhiên sẽ rò rỉ dữ liệu và làm điểm cao giả tạo.

## 4. `sample_type`

Nhãn lớp (`label`) dựa vào nguồn và bộ lọc. `sample_type` do **quy tắc tự động** gán để thống kê và phân tích lỗi, nên có thể sai ở một số dòng. Không dùng nó làm đặc trưng cho mô hình.

| Lớp | Giá trị |
|---|---|
| SQLi | `boolean_based`, `time_based`, `error_based`, `union_based`, `stacked_queries`, `comment_truncation`, `other` |
| XSS | `script_tag`, `event_handler`, `uri_scheme`, `html_tag`, `js_context` |
| Benign | `form_value`, `search_text`, `sql_keyword_text`, `web_keyword_text`, `special_chars`, `technical_value`; nhóm khó: `quoted_text`, `sql_like_sentence`, `review_sentence`, `markup_mention` |

Bộ red team có thêm tên kỹ thuật cho 42 ca viết tay (`double_url_encoding`, `inline_comment`…).

## 5. Nguồn và cách thu thập

| `source` | Nội dung | Giấy phép | Commit |
|---|---|---|---|
| `HttpParamsDataset` | Giá trị tham số HTTP: hợp lệ (gốc CSIC 2010), SQLi (sqlmap), XSS (xssya, FuzzDB) | MIT, © 2016 Morzeux | `926670a710` |
| `PayloadsAllTheThings` | Danh sách payload SQLi, XSS | MIT, © 2019 Swissky | `22a2a5f0a3` |
| `SecLists` | Danh sách payload SQLi, XSS | MIT, © 2018 Daniel Miessler | `d3d6b5508b` |
| `libinjection` | **Chỉ dùng cho bộ red team** | BSD, © 2012-2016 Nick Galbreath, © 2017-2024 libinjection Contributors | `40946c5c6a` |
| `lab_generated` | Mẫu hợp lệ nhóm tự tạo từ khuôn câu | của nhóm | |
| `redteam_manual` | 42 ca viết tay, **chỉ trong bộ red team** | của nhóm | |

Địa chỉ: <https://github.com/Morzeux/HttpParamsDataset>, <https://github.com/swisskyrepo/PayloadsAllTheThings>, <https://github.com/danielmiessler/SecLists>, <https://github.com/libinjection/libinjection>. Dataset CSIC 2010: <https://www.tic.itefi.csic.es/dataset/>.

Các bước xử lý:

1. **Lọc rác.** Bỏ dòng chú thích và mảnh vụn không đủ cơ sở gán nhãn, ví dụ `onclick`, `\u003c`, `insert` đứng một mình (1 069 dòng).
2. **Bỏ trùng tuyệt đối:** 184 dòng SQLi, 2 031 dòng XSS. Bản gần giống được giữ và đánh dấu bằng `variant_group`.
3. **Kiểm tra xung đột nhãn:** không có chuỗi nào xuất hiện ở hai lớp.
4. **Giới hạn SQLi** ở 6 000 mẫu gốc, chia đều theo loại, vì nguồn sqlmap rất lớn và lặp mẫu.
5. **Bỏ 4 995 giá trị hợp lệ** giống email, số định danh hoặc số thẻ. Dữ liệu CSIC là dữ liệu sinh tự động, nhưng vẫn bỏ để theo quy định của nhóm.
6. **Thêm benign khó.** Benign từ CSIC toàn chữ thường, ngắn, ít ký tự đặc biệt. Nếu chỉ dùng nguồn này, mô hình dễ học vẹt "có ký tự lạ là tấn công". Vì vậy chỉ lấy 3 000 giá trị từ CSIC và thêm mẫu tự tạo, trong đó 4 000 mẫu khó có dấu nháy, từ khóa SQL, thẻ HTML được nhắc tới, câu dài, viết hoa hoặc mã hóa URL. Sau bước này, 32,3% mẫu hợp lệ có dấu nháy (trước đó 5,6%).
7. **Bọc 25% số mẫu vào URL lab** (`lab.example`, tên miền dành riêng cho ví dụ), cùng bộ khuôn cho cả ba lớp để hình dạng URL không làm lộ nhãn.

## 6. Tính độc lập của bộ red team

- Không file nào của libinjection và không ca viết tay nào nằm trong `dataset/raw`.
- Mẫu test trùng chuỗi, hoặc trùng `variant_group` với tập huấn luyện, đã bị loại (51 SQLi, 639 XSS). Script tự dừng nếu còn trùng.
- SQLi trong bộ test **giữ nguyên nhãn của nguồn, không lọc theo từ khóa**. Nếu lọc như tập huấn luyện thì các ca né tránh khó nhất sẽ bị loại và tỉ lệ bỏ sót trông đẹp hơn thực tế.
- XSS trong bộ test vẫn qua bộ lọc dấu hiệu (bỏ 75 dòng), vì phần bị bỏ chủ yếu là mẹo CSS cũ và mảnh HTML không chạy script.
- Nhóm quyết định thêm benign khó sau khi so sánh **thống kê tổng hợp** (tỉ lệ dấu nháy, từ khóa, độ dài) giữa tập huấn luyện và bộ test. Không chuỗi nào của bộ test được chép sang, nhưng cần nêu rõ điều này trong báo cáo.
- Giới hạn: các bộ payload công khai chịu ảnh hưởng lẫn nhau, nên một số mẫu vẫn giống về ý tưởng dù khác chuỗi.

## 7. Hạn chế đã biết

- Dữ liệu HttpParamsDataset toàn chữ thường. Nên chuẩn hóa chữ hoa/thường khi tiền xử lý, hoặc kiểm tra xem mô hình có học theo dấu hiệu này không.
- XSS ít hơn hai lớp kia, nên dùng `class_weight="balanced"` hoặc cách tương đương, và xem F1 từng lớp thay vì chỉ Accuracy.
- Benign tự tạo sinh từ khuôn nên kém đa dạng hơn lưu lượng thật. Điểm trên tập kiểm tra nội bộ có thể cao hơn thực tế, nên cần xem cả kết quả red team.
- Một số payload XSS trỏ tới tên miền có thật (ví dụ `ha.ckers.org`). Chỉ phân tích chuỗi, **không render payload ra trang web khi chưa escape**.

## 8. Dữ liệu mở rộng: bốn loại tấn công mới

Phần này thêm file mới và **không sửa** các file ở mục 1. Code hiện tại vẫn chạy với 3 lớp cho tới khi Bảo Quốc và Tăng Thiện thêm nhãn.

| File (`dataset/raw/`) | Nhãn (`label`) | Số dòng | Số nhóm biến thể | Tự tạo trong lab | `id` |
|---|---|---|---|---|---|
| `cmdi_payloads.csv` | `CMDi` | 2 011 | 123 | 71% | `CMD-` |
| `path_traversal_payloads.csv` | `PathTraversal` | 3 750 | 1 842 | 12% | `PTR-` |
| `ssti_payloads.csv` | `SSTI` | 1 002 | 142 | 88% | `STI-` |
| `xxe_payloads.csv` | `XXE` | 531 | 56 | 87% | `XXE-` |
| `benign_extra_payloads.csv` | `Benign` | 4 972 | 150 | 100% | `BNX-` |

Tạo lại: `python dataset/build_multi_attack.py`. Thống kê chi tiết: `dataset/raw/build_stats_multi.json`. Các cột giống mục 3. Nguồn công khai là PayloadsAllTheThings và SecLists, cùng commit và giấy phép ở mục 5.

### Quy tắc gán nhãn

Câu hỏi chung: *nếu chuỗi này đứng riêng làm giá trị một tham số, nó có đủ dấu hiệu của đúng loại tấn công đó không?*

| Nhãn | Là tấn công khi | Không lấy |
|---|---|---|
| `CMDi` | Có dấu nối lệnh (`;`, `\|`, `&`, xuống dòng, `` ` ``, `$(`) đi kèm tên lệnh, hoặc mẫu Shellshock | Lệnh đứng một mình (`whoami`), chèn mã PHP, SSI |
| `PathTraversal` | Lùi thư mục từ 2 cấp, hoặc `..` kèm file hệ thống, hoặc cả chuỗi là đường dẫn hệ thống, hoặc `php://`, `file://` | Đường dẫn web bình thường, `../css/style.css` |
| `SSTI` | Biểu thức khuôn mẫu có phép tính hoặc truy cập đối tượng nội bộ (`{{7*7}}`, `{{config}}`) | Biến giữ chỗ (`{{ name }}`, `${price}`), từ đơn lẻ |
| `XXE` | Khai báo thực thể ngoài, DTD ngoài, XInclude, thực thể lồng nhau | XML, SVG, DTD nội bộ bình thường; XSS nằm trong XML |

Câu văn hoặc câu hỏi có **nhắc tới** lệnh, đường dẫn hay cú pháp khuôn mẫu là `Benign`.

`sample_type` mới: CMDi `command_separator`, `command_substitution`, `newline`, `time_based`, `shellshock`; PathTraversal `dot_dot`, `encoded_dot_dot`, `absolute_path`, `null_byte`, `stream_wrapper`; SSTI `expression_probe`, `object_access`, `code_execution`; XXE `file_read`, `external_url`, `parameter_entity`, `xinclude`, `entity_expansion`; Benign `path_mention`, `command_mention`, `template_mention`, `xml_text`.

### Khác với payload gốc

- `{FILE}` trong danh sách nguồn được thay bằng tên file cụ thể. Tên máy chủ có thật được thay bằng `lab.example`. Hai thay đổi này có ghi ở cột `notes`.
- Webshell và reverse shell bị bỏ, vì phần mềm diệt virus dễ xóa cả file.
- Mỗi nhóm biến thể giữ tối đa 25 mẫu gốc (chưa tính bản bọc URL).

### Hạn chế

- **XXE chỉ có 56 nhóm, trong đó 19 nhóm có mẫu từ nguồn công khai.** SSTI và CMDi phần lớn tự tạo. Nếu XXE học không tốt thì nên dùng luật cho lớp này. Điểm trên tập kiểm tra nội bộ sẽ cao hơn thực tế. Hãy báo số nhóm cùng với số dòng.
- XXE thường nằm trong body XML. Hệ thống phải đọc body thì mới bắt được.
- Một chuỗi có thể chứa nhiều loại (ví dụ `;cat /etc/passwd`). Nhãn theo cách chèn, không theo file đích.
- Nhãn gán theo nguồn và quy tắc, chỉ xem lại bằng mắt trên mẫu ngẫu nhiên.

> **Gửi Bảo Quốc:** thêm 4 nhãn và 5 file vào `LABELS`, `RAW_FILES` trong `machine_learning/data.py`. `RAW_FILES` đang gắn mỗi nhãn với một file, trong khi `Benign` giờ có hai file. Vẫn chia theo `variant_group`.
>
> **Gửi Văn Khánh:** đặc trưng nên thêm: số lần `../`, dấu nối lệnh, cặp `{{ }}` / `${ }` / `<% %>`, `<!ENTITY`. Lưu ý `%c0%ae`, `%u2216` và `0x2e` không được URL decode thông thường xử lý.

## 9. Bộ kiểm thử kín

Đức Hoàng giữ một bộ kiểm thử riêng cho 7 lớp, **ngoài repo**. Repo chỉ có `testing/sealed_test_manifest.json` (số ca và mã băm SHA-256) để chứng minh bộ này không bị sửa sau khi mô hình đã chốt. Mỗi lần dùng bộ kín để chỉnh mô hình là nó mất giá trị, nên chỉ chạy một lần, sau khi mô hình đã chốt.

Bộ kín không trùng chuỗi với dữ liệu huấn luyện và bộ 942 ca. Ca tấn công còn được kiểm tra không trùng nhóm biến thể, bằng cùng hàm gom nhóm của tập huấn luyện; ca `Benign` chỉ so chuỗi. Tuy vậy, các ca viết tay do cùng người làm dữ liệu huấn luyện soạn, nên vẫn chưa độc lập bằng một bộ do người ngoài nhóm viết.
