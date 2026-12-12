# CMake generated Testfile for 
# Source directory: /home/jean/MedHE-Secure-AI
# Build directory: /home/jean/MedHE-Secure-AI/build-openfhe
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test(medhe_tests "/home/jean/MedHE-Secure-AI/build-openfhe/medhe_tests")
set_tests_properties(medhe_tests PROPERTIES  _BACKTRACE_TRIPLES "/home/jean/MedHE-Secure-AI/CMakeLists.txt;100;add_test;/home/jean/MedHE-Secure-AI/CMakeLists.txt;0;")
subdirs("_deps/microsoft_seal-build")
