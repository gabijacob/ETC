use tfhe::boolean::prelude::*;
use chacha20::xor_homomorphic;

mod common;
use common::{generate_and_encrypt_32bits, xor_plain};

#[test]
fn test_xor() {
    let (client_key, server_key) = gen_keys();

    let mut total_time = std::time::Duration::new(0, 0);

    for _ in 0..10 {
        // generating and encrypting two random 32-bit integers
        let (_integer1, vec_plain1, vec_ct1) = generate_and_encrypt_32bits(&client_key);
        let (_integer2, vec_plain2, vec_ct2) = generate_and_encrypt_32bits(&client_key);

        // applying homomorphic xor
        let start_individual = std::time::Instant::now();
        let rotated_ct = xor_homomorphic(&vec_ct1, &vec_ct2, &server_key);
        total_time += start_individual.elapsed();

        // decrypting the result
        let mut decrypted_rotated = Vec::with_capacity(32);
        for i in 0..32 {
            decrypted_rotated.push(client_key.decrypt(&rotated_ct[i]));
        }

        // computing expected bits after xor
        let expected_xord = xor_plain(&vec_plain1, &vec_plain2);

        // verifying the result
        for i in 0..32 {
            assert_eq!(decrypted_rotated[i], expected_xord[i]);
        }
        
    }

    println!("Mean time xor homomorphic: {:?}", total_time / 10);
}