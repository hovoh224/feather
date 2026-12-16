//
//  PreSignCheck.swift
//  薯条签
//
//  签名前检查：证书过期、包名不在证书允许范围、应用需要 App Groups
//  但证书没有——这三类问题在签之前拦下来并说明怎么处理，
//  避免签完能装、核心功能却失效（玻璃工具类应用最常见的坑）。
//

import Foundation

struct PreSignCheckItem {
	enum Level {
		case ok
		case warn
		case block
	}

	let level: Level
	let message: String
}

enum PreSignChecker {

	static func run(app: AppInfoPresentable, cert: CertificatePair?, newBundleID: String?) -> [PreSignCheckItem] {
		guard let cert else {
			return [PreSignCheckItem(level: .warn, message: "还没选证书。先导入并选中一张证书，这里会检查它能不能签这个应用。")]
		}
		guard let provision = _provisionDictionary(for: cert) else {
			return [PreSignCheckItem(level: .block, message: "这张证书的描述文件读不出来，可能文件已损坏。重新导入证书后再试。")]
		}

		var items: [PreSignCheckItem] = []
		let entitlements = provision["Entitlements"] as? [String: Any] ?? [:]

		// 1. 描述文件过期
		if let expiration = provision["ExpirationDate"] as? Date {
			let days = Calendar.current.dateComponents([.day], from: Date(), to: expiration).day ?? 0
			if days < 0 {
				items.append(PreSignCheckItem(level: .block, message: "描述文件已经过期，签出来的应用装不上。换一张没过期的证书。"))
			} else if days <= 7 {
				items.append(PreSignCheckItem(level: .warn, message: "描述文件只剩 \(days) 天过期，签完尽快装，过期后应用会打不开。"))
			} else {
				items.append(PreSignCheckItem(level: .ok, message: "描述文件有效期还剩 \(days) 天。"))
			}
		}

		// 2. 包名是否被描述文件覆盖
		let appInfo = _appInfo(for: app)
		let targetBundleID = (newBundleID?.isEmpty == false ? newBundleID! : appInfo.bundleID)
		let pattern = _bundlePattern(from: entitlements)
		if pattern == "*" {
			items.append(PreSignCheckItem(level: .ok, message: "描述文件是通配包名，任何包名都能签。"))
		} else if pattern.hasSuffix(".*") {
			let prefix = String(pattern.dropLast(1))
			if targetBundleID.hasPrefix(prefix) {
				items.append(PreSignCheckItem(level: .ok, message: "包名 \(targetBundleID) 在描述文件允许范围内。"))
			} else {
				items.append(PreSignCheckItem(level: .block, message: "描述文件只允许 \(pattern) 开头的包名，当前包名 \(targetBundleID) 不在范围内。把新包名改成允许范围内的，或换一张通配证书。"))
			}
		} else if pattern == targetBundleID {
			items.append(PreSignCheckItem(level: .ok, message: "包名和描述文件完全一致。"))
		} else if !pattern.isEmpty {
			items.append(PreSignCheckItem(level: .block, message: "描述文件绑定的包名是 \(pattern)，和当前包名 \(targetBundleID) 不一致，装到手机上会被系统拒绝。把新包名改成描述文件绑定的包名，或换通配证书。"))
		}

		// 3. App Groups：应用需要、证书没有
		let certGroups = entitlements["com.apple.security.application-groups"] as? [String] ?? []
		let neededGroups = appInfo.neededGroups
		if !neededGroups.isEmpty && certGroups.isEmpty {
			items.append(PreSignCheckItem(level: .block, message: "这个应用需要 App Groups 权限（它要读其他应用的容器，比如玻璃工具类），但这张证书的描述文件里没有 App Groups。签出来能装，但核心功能会失效。换一张带 App Groups 的证书，或改走 SideStore/LiveContainer 路线。"))
		} else if !neededGroups.isEmpty {
			let missing = neededGroups.filter { !certGroups.contains($0) }
			if missing.isEmpty {
				items.append(PreSignCheckItem(level: .ok, message: "App Groups 对得上。"))
			} else {
				items.append(PreSignCheckItem(level: .warn, message: "应用需要的 App Groups 和证书里的不完全一致，签名时系统会按证书的组走，装好后请实测核心功能。"))
			}
		} else {
			items.append(PreSignCheckItem(level: .ok, message: "这个应用不需要 App Groups，证书有没有组都不影响。"))
		}

		// 4. 企业证书提示
		if provision["ProvisionsAllDevices"] as? Bool == true {
			items.append(PreSignCheckItem(level: .warn, message: "这是企业证书：装好后要在「设置 → 通用 → VPN 与设备管理」里信任一次。企业证书有被苹果吊销的可能，吊销后应用会打不开，重要应用建议另备免费签路线。"))
		}

		return items
	}

	// MARK: - 解析

	private static func _provisionDictionary(for cert: CertificatePair) -> [String: Any]? {
		guard
			let url = Storage.shared.getFile(.provision, from: cert),
			let data = try? Data(contentsOf: url),
			let xmlRange = data.range(of: Data("<?xml".utf8))
		else { return nil }

		let xmlData = data.subdata(in: xmlRange.lowerBound..<data.endIndex)
		guard
			let plist = try? PropertyListSerialization.propertyList(from: xmlData, format: nil),
			let dict = plist as? [String: Any]
		else { return nil }
		return dict
	}

	private static func _bundlePattern(from entitlements: [String: Any]) -> String {
		guard let appID = entitlements["application-identifier"] as? String else { return "" }
		guard let dot = appID.firstIndex(of: ".") else { return appID }
		return String(appID[appID.index(after: dot)...])
	}

	private struct _AppInfo {
		var bundleID: String = ""
		var neededGroups: [String] = []
	}

	private static func _appInfo(for app: AppInfoPresentable) -> _AppInfo {
		var info = _AppInfo()
		info.bundleID = app.identifier ?? ""
		guard let appDir = Storage.shared.getAppDirectory(for: app) else { return info }

		var executableName = ""
		if let dict = NSDictionary(contentsOf: appDir.appendingPathComponent("Info.plist")) {
			if let bundleID = dict["CFBundleIdentifier"] as? String, !bundleID.isEmpty {
				info.bundleID = bundleID
			}
			executableName = dict["CFBundleExecutable"] as? String ?? ""
		}

		// 应用自带描述文件里声明的 App Groups
		let embedded = appDir.appendingPathComponent("embedded.mobileprovision")
		if
			let data = try? Data(contentsOf: embedded),
			let xmlRange = data.range(of: Data("<?xml".utf8)),
			let plist = try? PropertyListSerialization.propertyList(
				from: data.subdata(in: xmlRange.lowerBound..<data.endIndex), format: nil
			),
			let dict = plist as? [String: Any],
			let ent = dict["Entitlements"] as? [String: Any],
			let groups = ent["com.apple.security.application-groups"] as? [String],
			!groups.isEmpty
		{
			info.neededGroups = groups
			return info
		}

		// 未签名应用往往没有描述文件：扫主程序里的 group.* 字符串兜底
		if !executableName.isEmpty {
			let exeURL = appDir.appendingPathComponent(executableName)
			if let data = try? Data(contentsOf: exeURL) {
				let capped = data.prefix(64 * 1024 * 1024)
				if let text = String(data: capped, encoding: .isoLatin1),
				   let regex = try? NSRegularExpression(pattern: "group\\.[A-Za-z0-9.\\-]{3,80}") {
					let range = NSRange(text.startIndex..., in: text)
					var found = Set<String>()
					for match in regex.matches(in: text, range: range) {
						if let r = Range(match.range, in: text) {
							found.insert(String(text[r]).trimmingCharacters(in: CharacterSet(charactersIn: ".")))
						}
					}
					info.neededGroups = found.sorted()
				}
			}
		}
		return info
	}
}
