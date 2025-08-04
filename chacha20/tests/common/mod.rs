use tfhe::boolean::prelude::*;

pub fn generate_and_encrypt_32bits(client_key: &ClientKey) -> (u32, Vec<bool>, Vec<Ciphertext>) {
    // generating random 32-bit integer
    let random_number = rand::random::<u32>();

    // decomposing random_number into 32 bits
    let mut vec_plain = Vec::with_capacity(32);
    for i in 0..32 {
        vec_plain.push(((random_number >> i) & 1) == 1);
    }

    // encrypting the bits
    let mut vec_ct = Vec::with_capacity(32);
    for i in 0..32 {
        vec_ct.push(client_key.encrypt(vec_plain[i]));
    }

    (random_number, vec_plain, vec_ct)
}

pub fn rotl_plain(vec_plain: &Vec<bool>, shift: usize) -> Vec<bool> {
    let mut rotated = vec![false; 32];
    for i in 0..32 {
        rotated[i] = vec_plain[(i + shift) % 32];
    }
    rotated
}

pub fn xor_plain(x: &Vec<bool>, y: &Vec<bool>) -> Vec<bool> {
    let mut out = Vec::with_capacity(32);
    for i in 0..32 {
        out.push(x[i] ^ y[i]);
    }
    out
}

pub fn add_plain(x: &Vec<bool>, y: &Vec<bool>) -> Vec<bool> {
    let mut out = vec![false; 32];
    let mut carry = false;

    for i in 0..32 {
        let x_bit = x[i] as u8;
        let y_bit = y[i] as u8;

        // sum x_bit XOR y_bit XOR carry
        let sum = x_bit ^ y_bit ^ carry as u8;

        // carry_out = (x_bit AND y_bit) OR (carry AND (x_bit XOR y_bit))
        carry = (x_bit & y_bit) | (carry as u8 & (x_bit ^ y_bit)) != 0;

        out[i] = sum & 1 == 1;
    }
    out
}

pub fn qr_plain(
    a: &mut Vec<bool>, 
    b: &mut Vec<bool>, 
    c: &mut Vec<bool>, 
    d: &mut Vec<bool>
) {
    // a += b; d ^= a; d <<<= 16;
    *a = add_plain(a, b);
    *d = xor_plain(d, a);
    *d = rotl_plain(d, 16);

    // c += d; b ^= c; b <<<= 12;
    *c = add_plain(c, d);
    *b = xor_plain(b, c);
    *b = rotl_plain(b, 12);

    // a += b; d ^= a; d <<<= 8;
    *a = add_plain(a, b);
    *d = xor_plain(d, a);
    *d = rotl_plain(d, 8);

    // c += d; b ^= c; b <<<= 7;
    *c = add_plain(c, d);
    *b = xor_plain(b, c);
    *b = rotl_plain(b, 7);
}