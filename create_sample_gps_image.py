from PIL import Image, ImageDraw

def create_gps_test_photo(filename="sample_gps_photo.jpg"):
    img = Image.new("RGB", (600, 400), color=(15, 23, 42))
    d = ImageDraw.Draw(img)
    d.text((50, 50), "MetaExtract GPS Test Image", fill=(0, 243, 255))
    d.text((50, 80), "Location: India Gate, New Delhi (Lat: 28.6139, Lon: 77.2090)", fill=(0, 255, 102))

    exif = img.getexif()
    exif[0x0110] = "iPhone 15 Pro Max"
    exif[0x010f] = "Apple"
    exif[0x0131] = "iOS 17.5"

    gps_ifd = exif.get_ifd(34853)
    gps_ifd[1] = "N"
    gps_ifd[2] = (28, 36, 50.04)
    gps_ifd[3] = "E"
    gps_ifd[4] = (77, 12, 32.4)

    img.save(filename, exif=exif)
    print(f"✅ Created sample GPS photo: {filename}")

if __name__ == "__main__":
    create_gps_test_photo()
