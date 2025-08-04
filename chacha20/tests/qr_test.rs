use tfhe::boolean::prelude::*;
use chacha20::qr_homomorphic;

mod common;
use common::{generate_and_encrypt_32bits, qr_plain};

#[test]
fn test_qr(){
    let (client_key, server_key) = gen_keys();

    let mut total_time = std::time::Duration::new(0, 0);

    for _ in 0..10 {

        // generating and encrypting 4 random 32-bit integers
        let (_a, mut vec_plain_a, mut vec_ct_a) = generate_and_encrypt_32bits(&client_key);
        let (_b, mut vec_plain_b, mut vec_ct_b) = generate_and_encrypt_32bits(&client_key);
        let (_c, mut vec_plain_c, mut vec_ct_c) = generate_and_encrypt_32bits(&client_key);
        let (_d, mut vec_plain_d, mut vec_ct_d) = generate_and_encrypt_32bits(&client_key);

        // applying homomorphic QR
        let start_individual = std::time::Instant::now();
        qr_homomorphic(&mut vec_ct_a, &mut vec_ct_b, &mut vec_ct_c, &mut vec_ct_d, &server_key, &client_key);
        total_time += start_individual.elapsed();


        // decrypting the results
        let mut decrypted_result_a = Vec::with_capacity(32);
        let mut decrypted_result_b = Vec::with_capacity(32);
        let mut decrypted_result_c = Vec::with_capacity(32);
        let mut decrypted_result_d = Vec::with_capacity(32);

        for i in 0..32 {
            decrypted_result_a.push(client_key.decrypt(&vec_ct_a[i]));
            decrypted_result_b.push(client_key.decrypt(&vec_ct_b[i]));
            decrypted_result_c.push(client_key.decrypt(&vec_ct_c[i]));
            decrypted_result_d.push(client_key.decrypt(&vec_ct_d[i]));
        }

        // computing expected results with plain QR
        qr_plain(&mut vec_plain_a, &mut vec_plain_b, &mut vec_plain_c, &mut vec_plain_d);

        // verifying the results
        for i in 0..32 {
            assert_eq!(decrypted_result_a[i], vec_plain_a[i]);
            assert_eq!(decrypted_result_b[i], vec_plain_b[i]);
            assert_eq!(decrypted_result_c[i], vec_plain_c[i]);
            assert_eq!(decrypted_result_d[i], vec_plain_d[i]);
        }
    }
    
    println!("Mean time qr homomorphic: {:?}", total_time / 10);
}