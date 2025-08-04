# ETC: Efficient Transciphering with Chacha20

This repository implements a homomorphic version of the cipher Chacha20. It is implemented in Rust, using the TFHE-rs library.

The branch 'SBSeg25' contains the boolean implementation of the cipher, described in the paper "Efficient Transciphering with Chacha20" by Gabriela Martins Jacob and Hilder Vitor Lima Pereira, published at [SBSeg 2025] (https://sbseg2025.ppgia.pucpr.br).

## Key Functions

The functions implemented are the homomorphic versions of the main components of Chach20. The following functions are included:

- ROTL: bitwise circular left rotation.
- XOR: bitwise xor operation.
- ADD: bitwise addition operation (Ripple Carry Adder).
- QR: quarter round Chacha20 function. QR(a, b, c, d) is composed of the following operations:
    a += b; d ^= a; d <<<= 16;
    c += d; b ^= c; b <<<= 12;
    a += b; d ^= a; d <<<=  8;
    c += d; b ^= c; b <<<=  7;
- CHACHA_BLOCK: the encryption function, which applies the 20 rounds of ChaCha20 to the initial state, composed by constant, key, nonce, and counter.

## Usage

To run this code, you need to have Rust installed.
After installing Rust, clone the repository and navigate to the project directory:

```chacha20```

Then, to run the tests, use the following command:

```cargo test --release```

To run the tests and visualize the mean execution times, use the following command:

```cargo test --release -- --nocapture```

Some tests tend to be very slow. You are encouraged to modify any tests to adapt to the number of iterations you want to run. The tests are located in the `chacha20/tests` folder. You can also run tests individually by specifying the test name:

```cargo test test_name --release```