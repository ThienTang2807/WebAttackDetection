# Nghiên cứu Cross-Site Scripting (phục vụ phát hiện)

Phụ trách: Đức Hoàng. Ví dụ chỉ để phân tích chuỗi, dùng `alert(1)`/`confirm(7)` vô hại.

## 1. Khái niệm

XSS (CWE-79) xảy ra khi ứng dụng đưa dữ liệu không tin cậy vào trang web mà không mã hóa đúng ngữ cảnh, khiến trình duyệt của nạn nhân chạy script của kẻ tấn công [1][2]. SQLi nhắm vào cơ sở dữ liệu ở máy chủ, còn XSS nhắm vào người dùng ở trình duyệt.

## 2. Ba loại XSS

| | Reflected (Type 1) | Stored (Type 2) | DOM-based (Type 0) |
|---|---|---|---|
| Payload nằm ở | request hiện tại (tham số URL, form) | CSDL, bình luận, log | URL hoặc nguồn dữ liệu phía trình duyệt |
| Lỗi nằm ở | mã máy chủ tạo HTML | mã máy chủ hiển thị dữ liệu đã lưu | JavaScript phía client |
| Nạn nhân | người bấm liên kết | mọi người xem trang | người mở liên kết |
| Ví dụ | `/search?q=<script>alert(1)</script>` | bình luận chứa `<img src=x onerror=alert(1)>` | `/page#<img src=x onerror=alert(1)>` với `innerHTML = location.hash` |
| Máy chủ thấy payload? | có | có, lúc lưu | có thể không |

DOM-based XSS được Amit Klein mô tả năm 2005 [3]. Phần sau dấu `#` không được trình duyệt gửi lên máy chủ.

**Hai hệ quả cho đề tài:**

1. Cùng một chuỗi `<img src=x onerror=alert(1)>` có thể là cả ba loại, tùy nơi nó được chèn. Vì vậy dataset **không** gán nhãn Reflected/Stored/DOM, chỉ phân theo dạng cú pháp.
2. Hệ thống phân tích URL phía máy chủ không thấy payload trong fragment, trừ khi người dùng dán cả URL vào. Đây là giới hạn phạm vi cần nêu trong báo cáo.

## 3. Phân loại theo dạng payload

Cột cuối là số mẫu trong `dataset/raw/xss_payloads.csv`.

| Dạng (`sample_type`) | Ví dụ | Dấu hiệu | Số mẫu |
|---|---|---|---|
| `script_tag` | `<script>alert(1)</script>` | thẻ `script` | 862 |
| `event_handler` | `<svg onload=alert(1)>` | `on…=` trong thẻ hoặc thuộc tính | 721 |
| `uri_scheme` | `<a href="javascript:alert(1)">` | `javascript:`, `data:text/html` | 899 |
| `html_tag` | `<iframe src=//lab.example>` | `iframe`, `object`, `embed`, `base`, CSS cũ `expression()` | 345 |
| `js_context` | `';alert(1)//` | thoát chuỗi JavaScript, **không có `<`** | 109 |

## 4. Ngữ cảnh xuất hiện

| Ngữ cảnh | Dữ liệu nằm ở `▮` | Payload cần |
|---|---|---|
| Nội dung HTML | `<p>▮</p>` | mở thẻ mới |
| Thuộc tính | `<input value="▮">` | đóng nháy, thêm sự kiện: `" autofocus onfocus=alert(1) x="` |
| URL | `<a href="▮">` | giao thức `javascript:` |
| Chuỗi JavaScript | `var a = '▮'` | đóng nháy: `'-alert(1)-'` |

Hai dòng cuối và dạng thuộc tính không cần ký tự `<`, nên quy tắc "có thẻ HTML mới là XSS" sẽ bỏ sót.

## 5. Kỹ thuật che giấu

| Kỹ thuật | Ví dụ |
|---|---|
| Đổi chữ hoa/thường | `<ScRiPt>` |
| URL encode 1 hoặc 2 lớp | `%3Cscript%3E`, `%253Cscript%253E` |
| HTML entity | `jav&#97;script:` |
| Escape JavaScript | `\u0061lert(1)` |
| Dấu `/` thay khoảng trắng | `<svg/onload=alert(1)>` |
| Không dùng ngoặc tròn | ``alert`1` `` |

## 6. Dễ báo nhầm

- `x < 7 && y > 9`, `Tom & Jerry <3 cheese`: có `<`, `>`, `&` nhưng không phải thẻ
- `Khi nào nên dùng onclick thay cho addEventListener?`: tên sự kiện trong câu hỏi
- `JavaScript: ngôn ngữ của web`: giống giao thức `javascript:`

## 7. Phòng chống và lưu ý cho chính ứng dụng của nhóm

Biện pháp gốc là mã hóa đầu ra theo ngữ cảnh, dùng template tự động escape, `textContent` thay `innerHTML` và Content-Security-Policy [4].

> **Gửi Tăng Thiện và Trung Kiên:** trang kết quả, lịch sử và log sẽ hiển thị lại đúng payload người dùng nhập. Nếu không escape, ứng dụng của nhóm sẽ dính Reflected XSS ở `result.html` và Stored XSS ở `history.html`. Hãy giữ autoescape của Jinja2, không dùng `|safe` với payload, và ghi SQL bằng truy vấn tham số hóa.

## Tài liệu tham khảo

1. MITRE, CWE-79. <https://cwe.mitre.org/data/definitions/79.html>
2. OWASP, Cross Site Scripting. <https://owasp.org/www-community/attacks/xss/>
3. A. Klein, "DOM Based Cross Site Scripting or XSS of the Third Kind", WASC, 2005. <http://www.webappsec.org/projects/articles/071105.shtml>
4. OWASP, Cross Site Scripting Prevention Cheat Sheet. <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>
5. PortSwigger, Cross-site scripting. <https://portswigger.net/web-security/cross-site-scripting>
