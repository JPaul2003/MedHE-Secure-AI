# Distributed under the OSI-approved BSD 3-Clause License.  See accompanying
# file Copyright.txt or https://cmake.org/licensing for details.

cmake_minimum_required(VERSION 3.5)

file(MAKE_DIRECTORY
  "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-src"
  "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-build"
  "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-subbuild/microsoft_seal-populate-prefix"
  "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-subbuild/microsoft_seal-populate-prefix/tmp"
  "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-subbuild/microsoft_seal-populate-prefix/src/microsoft_seal-populate-stamp"
  "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-subbuild/microsoft_seal-populate-prefix/src"
  "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-subbuild/microsoft_seal-populate-prefix/src/microsoft_seal-populate-stamp"
)

set(configSubDirs )
foreach(subDir IN LISTS configSubDirs)
    file(MAKE_DIRECTORY "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-subbuild/microsoft_seal-populate-prefix/src/microsoft_seal-populate-stamp/${subDir}")
endforeach()
if(cfgdir)
  file(MAKE_DIRECTORY "/home/jean/MedHE-Secure-AI/build-openfhe/_deps/microsoft_seal-subbuild/microsoft_seal-populate-prefix/src/microsoft_seal-populate-stamp${cfgdir}") # cfgdir has leading slash
endif()
