fn main() {
    println!("cargo:rerun-if-changed=../../assets/borealis.ico");
    let mut r = winresource::WindowsResource::new();
    r.set_icon("../../assets/borealis.ico")
        .set("ProductName", "Borealis Anti Virus")
        .set("FileDescription", "Borealis Anti Virus")
        .set("OriginalFilename", "Borealis.exe");
    r.compile().expect("the program icon and details could not be added");
}
