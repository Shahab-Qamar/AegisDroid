"""Android manifest XML namespace shared by metadata and detectors."""
ANDROID_NS = "http://schemas.android.com/apk/res/android"


def ns(attr):
    return f"{{{ANDROID_NS}}}{attr}"
