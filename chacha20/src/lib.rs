use tfhe::boolean::prelude::*;

// left rotation
pub fn rotl_homomorphic(input: &Vec<Ciphertext>, shift: usize, client_key: &ClientKey) -> Vec<Ciphertext> {
    let len = input.len();
    let mut out = vec![client_key.encrypt(false); len];

    // rotates the input vector to the left by "shift" positions
    for i in 0..len {
        out[i] = input[(i + shift) % len].clone();
    }

    out
}

// bitwise XOR
pub fn xor_homomorphic(a: &Vec<Ciphertext>, b: &Vec<Ciphertext>, server_key: &ServerKey) -> Vec<Ciphertext> {
    let mut out = Vec::with_capacity(32);

    // computes xor of two values
    for (bit_a, bit_b) in a.iter().zip(b.iter()) {
        out.push(server_key.xor(bit_a, bit_b));
    }
    out
}

// Ripple Carry Adder (RCA)
pub fn add_homomorphic(x: &Vec<Ciphertext>, y: &Vec<Ciphertext>, server_key: &ServerKey) -> Vec<Ciphertext> {
    let max_len = 32;

    // initializing out vector and carry=0
    let mut out = Vec::with_capacity(max_len);
    let mut carry = server_key.trivial_encrypt(false);

    for i in 0..32{
        // current bits of x and y
        let x_bit = &x[i];
        let y_bit = &y[i];

        // partial sum (without carry): sum_bit = x_bit XOR y_bit
        let x_xor_y = server_key.xor(x_bit, y_bit);

        // sum with carry: sum_bit = x_bit XOR y_bit XOR carry
        let sum_bit = server_key.xor(&x_xor_y, &carry);

        // carry-out: carry_out = (x_bit AND y_bit) OR (carry AND (x_bit XOR y_bit))
        let carry_out_1 = server_key.and(x_bit, y_bit);
        let carry_out_2 = server_key.and(&carry, &x_xor_y);
        let carry_out = server_key.or(&carry_out_1, &carry_out_2);

        // add sum bit to result
        out.push(sum_bit);

        // update carry
        carry = carry_out;
    }
    out
}

// chacha20 quarter round function
pub fn qr_homomorphic(
    a: &mut Vec<Ciphertext>, 
    b: &mut Vec<Ciphertext>, 
    c: &mut Vec<Ciphertext>, 
    d: &mut Vec<Ciphertext>, 
    server_key: &ServerKey,
    client_key: &ClientKey
) {
    // a += b; d ^= a; d <<<= 16;
    *a = add_homomorphic(a, b, server_key);
    *d = xor_homomorphic(d, a, server_key);
    *d = rotl_homomorphic(d, 16, client_key);
    
    // c += d; b ^= c; b <<<= 12;
    *c = add_homomorphic(c, d, server_key);
    *b = xor_homomorphic(b, c, server_key);
    *b = rotl_homomorphic(b, 12, client_key);
    
    // a += b; d ^= a; d <<<= 8;
    *a = add_homomorphic(a, b, server_key);
    *d = xor_homomorphic(d, a, server_key);
    *d = rotl_homomorphic(d, 8, client_key);
    
    // c += d; b ^= c; b <<<= 7;
    *c = add_homomorphic(c, d, server_key);
    *b = xor_homomorphic(b, c, server_key);
    *b = rotl_homomorphic(b, 7, client_key);
}

// chacha block function
pub fn chacha_block_homomorphic(initial_state: Vec<Ciphertext>, server_key: &ServerKey, client_key: &ClientKey) -> Vec<Ciphertext> {

    // initial state
    let mut state = Vec::new();

    // copying the initial state to the state
    state.extend_from_slice(&initial_state);

    // executing 20 Chacha20 rounds
    for _ in (0..20).step_by(2) {
        // odd round
    
        // QR(0, 4, 8, 12)
        let mut a = state[0..32].to_vec();
        let mut b = state[128..160].to_vec();
        let mut c = state[256..288].to_vec();
        let mut d = state[384..416].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
        
        // copying data back to the state
        state[0..32].clone_from_slice(&a);
        state[128..160].clone_from_slice(&b);
        state[256..288].clone_from_slice(&c);
        state[384..416].clone_from_slice(&d);
        
        // QR(1, 5, 9, 13)
        let mut a = state[32..64].to_vec();
        let mut b = state[160..192].to_vec();
        let mut c = state[288..320].to_vec();
        let mut d = state[416..448].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
    
        state[32..64].clone_from_slice(&a);
        state[160..192].clone_from_slice(&b);
        state[288..320].clone_from_slice(&c);
        state[416..448].clone_from_slice(&d); 
    
        // QR(2, 6, 10, 14)
        let mut a = state[64..96].to_vec();
        let mut b = state[192..224].to_vec();
        let mut c = state[320..352].to_vec();
        let mut d = state[448..480].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
    
        state[64..96].clone_from_slice(&a);
        state[192..224].clone_from_slice(&b);
        state[320..352].clone_from_slice(&c);
        state[448..480].clone_from_slice(&d);
        
        // QR(3, 7, 11, 15)
        let mut a = state[96..128].to_vec();
        let mut b = state[224..256].to_vec();
        let mut c = state[352..384].to_vec();
        let mut d = state[480..512].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
    
        state[96..128].clone_from_slice(&a);
        state[224..256].clone_from_slice(&b);
        state[352..384].clone_from_slice(&c);
        state[480..512].clone_from_slice(&d);
    
        // even round
        // QR(0, 5, 10, 15)
        let mut a = state[0..32].to_vec();
        let mut b = state[160..192].to_vec();
        let mut c = state[320..352].to_vec();
        let mut d = state[480..512].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
        
        state[0..32].clone_from_slice(&a);
        state[160..192].clone_from_slice(&b);
        state[320..352].clone_from_slice(&c);
        state[480..512].clone_from_slice(&d);
    
        // QR(1, 6, 11, 12)
        let mut a = state[32..64].to_vec();
        let mut b = state[192..224].to_vec();
        let mut c = state[352..384].to_vec();
        let mut d = state[384..416].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
    
        state[32..64].clone_from_slice(&a);
        state[192..224].clone_from_slice(&b);
        state[352..384].clone_from_slice(&c);
        state[384..416].clone_from_slice(&d);
    
        // QR(2, 7, 8, 13)
        let mut a = state[64..96].to_vec();
        let mut b = state[224..256].to_vec();
        let mut c = state[256..288].to_vec();
        let mut d = state[416..448].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
    
        state[64..96].clone_from_slice(&a);
        state[224..256].clone_from_slice(&b);
        state[256..288].clone_from_slice(&c);
        state[416..448].clone_from_slice(&d);
    
        // QR(3, 4, 9, 14)
        let mut a = state[96..128].to_vec();
        let mut b = state[128..160].to_vec();
        let mut c = state[288..320].to_vec();
        let mut d = state[448..480].to_vec();
        
        qr_homomorphic(&mut a, &mut b, &mut c, &mut d, server_key, client_key);
    
        state[96..128].clone_from_slice(&a);
        state[128..160].clone_from_slice(&b);
        state[288..320].clone_from_slice(&c);
        state[448..480].clone_from_slice(&d);
    }
    
    let mut keystream: Vec<Ciphertext> = Vec::new();

    // adding the state to the initial value bits
    for i in 0..16 {
        let start_idx = i * 32;
        let end_idx = start_idx + 32;
    
        let sum_cipher = add_homomorphic(
            &initial_state[start_idx..end_idx].to_vec(), 
            &state[start_idx..end_idx].to_vec(), 
            server_key
        );
    
        keystream.extend(sum_cipher);
    }
    keystream
}