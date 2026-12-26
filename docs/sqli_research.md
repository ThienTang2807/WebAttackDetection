# Nghiên cứu SQL Injection (phục vụ phát hiện)

Phụ trách: Đức Hoàng. Ví dụ chỉ để phân tích chuỗi, không thử trên hệ thống không được cấp phép.

## 1. Khái niệm và nguyên lý

SQL Injection (CWE-89) xảy ra khi ứng dụng ghép dữ liệu người dùng vào câu lệnh SQL, khiến một phần dữ liệu bị hiểu thành cú pháp lệnh [1][2].

```python
# Có lỗi: ghép chuỗi
sql = "SELECT * FROM users WHERE name = '" + name + "'"
# name = ' OR '1'='1   ->   ... WHERE name = '' OR '1'='1'   (luôn đúng)

# An toàn: tham số hóa, dữ liệu không bao giờ thành cú pháp
cur.execute("SELECT * FROM users WHERE name = ?", (name,))
```

## 2. Bảng phân loại

Nhóm theo cách khai thác, dựa trên Halfond và cộng sự [3] và PortSwigger [4]. Cột cuối là số mẫu trong `dataset/raw/sqli_payloads.csv`.

| Loại (`sample_type`) | Ý tưởng | Ví dụ minh họa | Dấu hiệu trong chuỗi | Số mẫu |
|---|---|---|---|---|
| Boolean-based | Thêm điều kiện luôn đúng/sai rồi so sánh phản hồi | `1' OR '1'='1` | `OR`/`AND` kèm phép so sánh, nháy không cân | 1 656 |
| Union-based | Ghép kết quả của truy vấn khác | `1 UNION SELECT NULL,NULL--` | `UNION SELECT`, chuỗi `NULL,NULL`, `ORDER BY n` | 1 695 |
| Error-based | Ép CSDL đưa dữ liệu vào thông báo lỗi | `1 AND EXTRACTVALUE(1,CONCAT(0x5c,VERSION()))` | `EXTRACTVALUE`, `UPDATEXML`, `CONVERT(INT,…)` | 1 499 |
| Time-based | Suy ra đúng/sai từ thời gian trả lời | `1 AND SLEEP(1)` | `SLEEP`, `WAITFOR DELAY`, `PG_SLEEP`, `BENCHMARK` | 1 688 |
| Stacked queries | Kết thúc lệnh cũ, chạy lệnh mới | `1; SELECT 1--` | dấu `;` theo sau là từ khóa lệnh | 697 |
| Comment truncation | Dùng chú thích để cắt phần còn lại của câu lệnh | `admin'--` | nháy đi liền `--`, `#`, `/*` | 119 |
| Khác | Không khớp quy tắc nào ở trên | `SELECT @@version` | từ khóa SQL, biến hệ thống | 146 |

Boolean-based và time-based còn gọi chung là *blind SQLi* vì ứng dụng không trả dữ liệu trực tiếp.

## 3. Kỹ thuật che giấu và ảnh hưởng tới phát hiện

| Kỹ thuật | Ví dụ | Gợi ý cho tiền xử lý |
|---|---|---|
| Đổi chữ hoa/thường | `uNiOn SeLeCt` | đưa về chữ thường |
| Comment thay khoảng trắng | `UNION/**/SELECT` | thay comment bằng khoảng trắng |
| Tab, xuống dòng | `1'%09OR%0a1=1` | gộp mọi loại khoảng trắng |
| URL encode 1 hoặc nhiều lớp | `%2527` → `%27` → `'` | decode lặp có giới hạn số lần |
| Toán tử tương đương | `\|\|` thay `OR`, `LIKE` thay `=` | không chỉ dựa vào từ `OR` và dấu `=` |
| Ghép ký tự, số hex | `CHAR(65)`, `0x41` | đặc trưng đếm hàm và chuỗi hex |

Chỉ dùng bản đã decode để trích đặc trưng, luôn giữ bản gốc để đối chiếu.

## 4. Dễ báo nhầm

Từ khóa đơn lẻ không đủ để kết luận. Các chuỗi sau đều hợp lệ:

- `O'Brien`: dấu nháy trong tên riêng
- `Select your seat from the union hall table`: ba từ khóa SQL trong câu tiếng Anh
- `Drop-off point; update at 7:30 -- bring ID`: có `;` và `--`

Dấu hiệu đáng tin hơn là **tổ hợp**: nháy không cân + toán tử + so sánh, hoặc từ khóa đứng đúng thứ tự cú pháp.

## 5. Phòng chống

Phát hiện bằng học máy chỉ là lớp bổ sung. Biện pháp gốc là truy vấn tham số hóa, danh sách cho phép với tên bảng/cột, tài khoản CSDL đặc quyền tối thiểu và không trả lỗi CSDL ra ngoài [5].

## Tài liệu tham khảo

1. MITRE, CWE-89. <https://cwe.mitre.org/data/definitions/89.html>
2. OWASP, SQL Injection. <https://owasp.org/www-community/attacks/SQL_Injection>
3. W. G. J. Halfond, J. Viegas, A. Orso, "A Classification of SQL Injection Attacks and Countermeasures", ISSSE 2006. <https://sites.cc.gatech.edu/home/orso/papers/halfond.viegas.orso.ISSSE06.pdf>
4. PortSwigger, SQL injection. <https://portswigger.net/web-security/sql-injection>
5. OWASP, SQL Injection Prevention Cheat Sheet. <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>
