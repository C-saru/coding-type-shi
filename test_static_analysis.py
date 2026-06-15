from tools.static_analysis import ApktoolWrapper

wrapper = ApktoolWrapper()

# Test invalid input_dir in build
res = wrapper.build("-invalid_dir", "out.apk")
print(res)

# Test invalid output_apk in build
res = wrapper.build("valid_dir", "-out.apk")
print(res)

# Test invalid apk_path in decode
res = wrapper.decode("-invalid.apk", "out_dir")
print(res)

# Test invalid output_dir in decode
res = wrapper.decode("valid.apk", "-out_dir")
print(res)
