package domain

// ValidIdentifier 报告 s 是否是可用于 task、run、evidence
// 引用和 artifact 名称的安全标识符：1 到 64 字节，以字母
// 数字开头，后续仅限字母数字、点、连字符和下划线。它是
// 跨包标识符语法的唯一权威来源；首字节必须是字母数字这一
// 要求已经排除了遍历名 "." 和 ".."，
// 因此无需单独比较。
func ValidIdentifier(s string) bool {
	return identifier.MatchString(s)
}
