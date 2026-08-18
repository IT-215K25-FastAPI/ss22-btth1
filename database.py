# database.py
# Module giả lập database bằng dictionary trong RAM (bộ nhớ)
# Trong thực tế sẽ dùng PostgreSQL, MySQL, MongoDB,...

# Dictionary lưu thông tin người dùng
# Key: username (chuỗi)
# Value: dict chứa username và hashed_password
users_db = {}
