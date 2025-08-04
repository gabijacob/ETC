use tfhe::boolean::prelude::*;
use chacha20::rotl_homomorphic;

mod common;
use common::{generate_and_encrypt_32bits, rotl_plain};

#[test]
fn test_rotl() {
    use rand::Rng;
    let mut rng = rand::thread_rng();

    let (client_key, _server_key) = gen_keys();

    let mut total_time = std::time::Duration::new(0, 0);

    for _ in 0..10 {
        // generating a random shift from 0 to 31
        let shift = rng.gen_range(0..32);

        // generating and encrypting a random 32-bit integer
        let (_integer, vec_plain, vec_ct) = generate_and_encrypt_32bits(&client_key);

        // applying rotation
        let start_individual = std::time::Instant::now();
        let rotated_ct = rotl_homomorphic(&vec_ct, shift, &client_key);
        total_time += start_individual.elapsed();

        // decrypting the result
        let mut decrypted_rotated = Vec::with_capacity(32);
        for i in 0..32 {
            decrypted_rotated.push(client_key.decrypt(&rotated_ct[i]));
        }

        // computing expected bits after rotation
        let expected_rotated = rotl_plain(&vec_plain, shift);

        // verifying the result
        for i in 0..32 {
            assert_eq!(decrypted_rotated[i], expected_rotated[i]);
        }
    }

    println!("Mean time rotl homomorphic: {:?}", total_time / 10);
}