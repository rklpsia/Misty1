## Запуск тестов
py misty1_project.py self-test
py tests/test_project.py
py tests/integrity_demo.py

py misty1_project.py encrypt input.bin encrypted.m1 \
  --key 00112233445566778899aabbccddeeff \
  --mac-key ffeeddccbbaa99887766554433221100

py misty1_project.py decrypt encrypted.m1 restored.bin \
  --key 00112233445566778899aabbccddeeff \
  --mac-key ffeeddccbbaa99887766554433221100


