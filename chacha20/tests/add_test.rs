use tfhe::boolean::prelude::*;
use chacha20::add_homomorphic;

mod common;
use common::{generate_and_encrypt_32bits, add_plain};

#[test]
fn test_add(){
    let (client_key, server_key) = gen_keys();

    let mut total_time = std::time::Duration::new(0, 0);

    for _ in 0..10 {
        // generating and encrypting two random 32-bit integers
        let (_integer1, vec_plain1, vec_ct1) = generate_and_encrypt_32bits(&client_key);
        let (_integer2, vec_plain2, vec_ct2) = generate_and_encrypt_32bits(&client_key);

        // applying homomorphic addition
        let start_individual = std::time::Instant::now();
        let result_ct = add_homomorphic(&vec_ct1, &vec_ct2, &server_key);
        total_time += start_individual.elapsed();

        // decrypting the result
        let mut decrypted_result = Vec::with_capacity(32);
        for i in 0..32 {
            decrypted_result.push(client_key.decrypt(&result_ct[i]));
        }

        // computing expected bits with RCA
        let expected_result = add_plain(&vec_plain1, &vec_plain2);
        
        // verifying the result
        for i in 0..32 {
            assert_eq!(decrypted_result[i], expected_result[i]);
        }
    }

    println!("Mean time add homomorphic: {:?}", total_time / 10);
}